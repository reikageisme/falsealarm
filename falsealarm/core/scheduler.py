"""
FalseAlarm — Scan Scheduler

Orchestrates the execution of scan modules. Manages module registration,
sequential/parallel execution, result aggregation, and pause/resume
via the SQLite database.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from typing import TYPE_CHECKING
from urllib.parse import quote, urlparse

from rich.markdown import Markdown
from rich.panel import Panel

from falsealarm.core.utils import changes_state

if TYPE_CHECKING:
    from falsealarm.core.config import ScanConfig
    from falsealarm.core.db import Database
    from falsealarm.core.engine import AsyncEngine
    from falsealarm.core.logger import FalseAlarmLogger



def _host_key(url: str) -> tuple[str, int | None]:

    p = urlparse(url)
    default = {"http": 80, "https": 443}.get(p.scheme)
    port = p.port if p.port not in (None, default) else None
    return (p.hostname or "").lower(), port


def dedupe_http_targets(items: list) -> list[str]:
    """Pick the live URLs worth scanning downstream from httpprobe results.

    The same site is often reachable over both http:// and https://. Scanning
    both doubles every downstream request for no new information, so an
    http:// URL is dropped when the same host is also live over https:// and
    the http one either redirects to that https host or serves an identical
    page (same similarity hash). Redirects to *other* hosts are kept out too:
    their real content belongs to the redirect target, not this URL.
    """

    live = [i for i in items if isinstance(i, dict) and i.get("alive") and i.get("url")]
    https_by_host = {_host_key(i["url"])[0]: i for i in live if str(i["url"]).startswith("https://")}

    keep: list[str] = []
    for item in live:
        url = str(item["url"])
        status = int(item.get("status") or 0)
        location = str(item.get("redirect") or "")
        host = _host_key(url)[0]
        if url.startswith("http://") and host in https_by_host:
            twin = https_by_host[host]
            redirects_to_https = 300 <= status < 400 and location.startswith("https://") and \
                (urlparse(location).hostname or "").lower() == host
            same_page = item.get("sim_hash") and item.get("sim_hash") == twin.get("sim_hash")
            if redirects_to_https or same_page:
                continue
        if 300 <= status < 400 and location:
            loc_host = (urlparse(location).hostname or host).lower()
            if loc_host != host:
                continue  # off-host redirect: nothing of this host to scan
        keep.append(url)
    return keep


class ScanScheduler:
    """Orchestrate module execution and manage scan lifecycle.

    The scheduler is responsible for:
    - Registering available scan modules
    - Running modules in sequence or selectively
    - Saving results to the database
    - Supporting pause/resume via scan IDs
    - Aggregating results from all modules

    Args:
        config: ScanConfig with target and module selection.
        engine: AsyncEngine for HTTP operations.
        db: Database for state persistence.
        logger: Logger for output.
    """

    # Non-default web ports worth feeding downstream. The default ports
    # (80/443) are intentionally excluded: the supplied root is already an
    # httpprobe entry point, so re-adding them would only duplicate work.
    HTTP_PORTS = {3000, 5000, 5601, 8000, 8008, 8080, 8081, 8888, 9000, 9090}
    HTTPS_PORTS = {8443, 9443, 10443}

    def __init__(
        self,
        config: "ScanConfig",
        engine: "AsyncEngine",
        db: "Database",
        logger: "FalseAlarmLogger",
    ):
        self.config = config
        self.engine = engine
        self.db = db
        self.logger = logger
        self._modules: dict[str, type] = {}
        self._scan_id: str | None = None
        self.duration = 0.0
        self.interrupted = False
        self._finished: dict[str, dict] = {}  # steps a resumed scan does not repeat
        self._running: asyncio.Task | None = None
        from falsealarm.core.scope import ScopeGuard

        self._scope = ScopeGuard(getattr(config, "scope", None), getattr(config, "exclude_scope", None))
        self._discover_modules()

    def _discover_modules(self) -> None:
        """Automatically discover and register all subclasses of BaseModule in the modules package."""
        import importlib
        import inspect
        import pkgutil

        # We need to import falsealarm.modules so we can scan it
        import falsealarm.modules as modules_pkg
        from falsealarm.modules.base import BaseModule

        # Load all modules in the package
        prefix = modules_pkg.__name__ + "."
        for _, modname, _ in pkgutil.iter_modules(modules_pkg.__path__, prefix):
            try:
                module = importlib.import_module(modname)
                # Find classes in the module that inherit from BaseModule (and are not BaseModule itself)
                for name, obj in inspect.getmembers(module, inspect.isclass):
                    if issubclass(obj, BaseModule) and obj is not BaseModule:
                        # Ensure it has a name
                        if hasattr(obj, 'name') and obj.name:
                            self._modules[obj.name] = obj
            except Exception as e:
                self.logger.error(f"Failed to load module {modname}: {e}")

    @property
    def scan_id(self) -> str | None:
        """Public accessor for the current scan's ID."""
        return self._scan_id

    def stop(self) -> None:
        """End the scan early; :meth:`run` still returns what was found so far."""
        self.interrupted = True
        if self._running is not None:
            self._running.cancel()

    def _keep_partial(self, module: str, results: dict) -> None:
        """Add findings a stopped or failed module had already confirmed."""
        found = getattr(self.logger, "recorded", {}).get(module)
        if found:
            data = results.setdefault(module, {"module": module, "data": []}).setdefault("data", [])
            data.extend(item for item in found if item not in data)

    def register_module(self, module_class) -> None:
        """Manually register a module class (mostly for testing).

        Args:
            module_class: A subclass of BaseModule with a 'name' attribute.
        """
        self._modules[module_class.name] = module_class

    def get_available_modules(self) -> list[str]:
        """Return list of registered module names."""
        return list(self._modules.keys())

    async def run(self) -> dict:
        """Run all selected modules based on the DAG pipeline.

        Executes modules according to dependency graph, saving each result to the
        database. Returns a dict mapping module names to their results.
        """
        from falsealarm.core.pipeline import PipelineManager
        from falsealarm.core.utils import canonical_url
        from falsealarm.core.waf_detect import detect_waf
        from falsealarm.modules.base import ModuleResult

        pipeline = PipelineManager(self.config)
        requested_modules = pipeline.get_allowed_modules()
        unknown_modules = [m for m in requested_modules if m not in self._modules]
        if unknown_modules:
            self.logger.warning(
                f"Unknown module(s): {', '.join(unknown_modules)}. "
                f"Available: {', '.join(sorted(self._modules))}"
            )
        allowed_modules = [m for m in requested_modules if m in self._modules]

        if not allowed_modules:
            self.logger.warning("No modules to run for this profile.")
            return {}

        # Start engine
        await self.engine.start()

        # WAF Detection (Phase 1)
        self.logger.info("Running pre-scan WAF detection...")
        waf_detected, waf_name = await detect_waf(self.config.target, self.engine)
        if waf_detected:
            self.config.waf_detected = True
            self.config.waf_name = waf_name
            self.logger.warning(f"Target is protected by WAF/CDN: {waf_name}. Results may be unreliable.")
            if self.config.adaptive_rate:
                self.logger.info("Adaptive rate limiting will adjust automatically.")

        # Create scan record
        config_json = json.dumps(self.config.to_dict(), default=str)
        if self._scan_id is None:
            self._scan_id = await self.db.create_scan(self.config.target, config_json)

        if not self.logger.silent:
            from falsealarm.core.ui import scan_header

            scan_header(
                self.logger.console, self.config.target, allowed_modules, self.config,
                self._scan_id, self.config.waf_name if self.config.waf_detected else None,
            )
        self.logger.start_dashboard(lambda: getattr(self.engine, "stats", None))

        all_results = {}
        total_start = time.time()

        # Simple BFS traversal of the DAG
        queue = []

        # We start with the entry points and the initial target
        for ep in pipeline.get_entry_points():
            if ep in allowed_modules:
                queue.append((ep, self.config.target))

        executed_nodes = set() # (module_name, target)

        try:
            while queue and not self.interrupted:
                current_module, current_target = queue.pop(0)

                current_target = canonical_url(current_target)
                node_id = f"{current_module}:{current_target}"
                if node_id in executed_nodes:
                    continue
                executed_nodes.add(node_id)
                self.logger.stage(current_module, current_target)

                try:
                    # Temporarily override target config for run_module
                    original_target = self.config.target
                    self.config.target = current_target
                    try:
                        saved = self._finished.get(node_id)
                        if saved is not None:
                            result = ModuleResult(module=current_module, target=current_target,
                                                  data=saved.get("data") or [], stats=saved.get("stats") or {})
                        else:
                            self._running = asyncio.ensure_future(self.run_module(current_module))
                            result = await self._running
                    finally:
                        self._running = None
                        self.config.target = original_target

                    if result:
                        # Store results. We aggregate if multiple targets run the same module.
                        if current_module not in all_results:
                            all_results[current_module] = result.to_dict()
                        else:
                            all_results[current_module].setdefault("data", []).extend(result.data)

                        # Extract new targets for downstream
                        new_targets = self._extract_downstream_targets(current_module, result.data)
                        if current_module in ("js_analysis", "openapi"):
                            self._note_endpoints(current_target, result.data)
                        if current_module in {"crawl", "js_analysis", "openapi", "wayback"}:
                            vars(self.engine).setdefault("discovered_urls", set()).update(new_targets)
                            # The page itself was requested by the user: test it too.
                            new_targets = [current_target, *new_targets]
                        if not new_targets and current_module not in {"subdomain", "portscan", "httpprobe"}:
                            # Fallback to the same target if module doesn't generate new ones
                            new_targets = [current_target]

                        downstreams = pipeline.get_downstream(current_module)
                        for ds in downstreams:
                            if ds == "access":  # looks at the endpoints of a site together
                                queue.append((ds, current_target))
                                continue
                            for nt in new_targets if ds != "cors" else self._cors_targets(current_module, result.data,
                                                                                          new_targets):
                                queue.append((ds, nt))

                except asyncio.CancelledError:
                    if not self.interrupted:  # the whole program is being cancelled
                        raise
                    self._keep_partial(current_module, all_results)
                    break
                except Exception as e:
                    self.logger.error(
                        f"Module '{current_module}' failed on {current_target}: {e}"
                    )
                    self._keep_partial(current_module, all_results)
                    if current_module not in all_results:
                        all_results[current_module] = {"error": str(e)}
        finally:
            self.logger.stop_dashboard()

        total_duration = round(time.time() - total_start, 2)
        self.duration = total_duration

        # Update scan status
        await self.db.update_scan_status(self._scan_id, "interrupted" if self.interrupted else "completed")

        if getattr(self.logger, "pipe_mode", False):
            # Normal runs end with the summary panel; pipe mode has no panel.
            self.logger.success(f"Scan complete in {total_duration}s | Scan ID: {self._scan_id}")

        if self.config.ai_triage and not self.interrupted:
            self.logger.module_header("AI Triage Analysis")
            ai, provider_name = self._select_ai_provider()
            if ai is None:
                self.logger.error(
                    "No AI provider configured. Set LLM_API_BASE + LLM_API_KEY (OpenAI-compatible, "
                    "e.g. a local gateway) or GEMINI_API_KEY."
                )
            else:
                self.logger.info(f"Initializing AI provider ({provider_name})...")
                try:
                    self.logger.info("Sending scan results to AI for analysis. This may take a few seconds...")

                    prompt = (
                        "You are a professional Penetration Tester and Bug Bounty Hunter. "
                        "I have provided you with a JSON dump of my reconnaissance and vulnerability scan results. "
                        "Please analyze this data and provide a concise, highly actionable report in Markdown format. "
                        "Focus on:\n"
                        "1. The most critical vulnerabilities or exposed endpoints found.\n"
                        "2. Potential attack vectors based on the technology stack or discovered paths.\n"
                        "3. Recommendations for further manual testing.\n"
                        "Do not just list the data back to me. Provide hacker-oriented insights."
                    )

                    analysis = await ai.analyze(data=all_results, prompt=prompt)

                    if not self.logger.silent:
                        self.logger.console.print("\n")
                        self.logger.console.print(Panel(
                            Markdown(analysis),
                            title="[bold magenta]🧠 AI Vulnerability Assessment[/bold magenta]",
                            border_style="magenta",
                            padding=(1, 2)
                        ))
                except Exception as e:
                    self.logger.error(f"AI Triage failed: {e}")

        return all_results

    def _select_ai_provider(self):
        """Choose the AI provider from the environment.

        An OpenAI-compatible endpoint (LLM_API_BASE/LLM_API_KEY/FALSEALARM_LLM,
        also OPENAI_*) takes precedence so users can point triage at a local gateway;
        otherwise fall back to Gemini (GEMINI_API_KEY).
        """
        from falsealarm.core.ai.openai_provider import OpenAIProvider

        if OpenAIProvider.is_configured():
            provider = OpenAIProvider()
            return provider, f"OpenAI-compatible · {provider.model} @ {provider.base_url}"
        gemini_key = os.environ.get("GEMINI_API_KEY")
        if gemini_key:
            from falsealarm.core.ai.gemini_provider import GeminiProvider
            return GeminiProvider(api_key=gemini_key), "Gemini"
        return None, ""

    def _extract_downstream_targets(self, module_name: str, data: list) -> list[str]:
        """Extract URLs/domains from a module's output to feed into downstream modules."""
        from falsealarm.core.utils import canonical_url

        targets = []
        for item in data:
            if module_name == "subdomain":
                domain = item.get("domain")
                if domain: targets.append(domain)
            elif module_name == "portscan":
                # Promote open non-default web ports (8000/8008/8080/8443/8888)
                # into the pipeline. Previously only 8080/8443 were forwarded,
                # so services on 8000/8008/8888 were silently dropped.
                port = item.get("port")
                target = item.get("target")
                if target and port in self.HTTP_PORTS | self.HTTPS_PORTS:
                    scheme = "https" if port in self.HTTPS_PORTS else "http"
                    targets.append(f"{scheme}://{target}:{port}")
            elif module_name == "httpprobe":
                pass  # handled below with scheme de-duplication
        if module_name == "httpprobe":
            targets.extend(dedupe_http_targets(data))
        elif module_name == "crawl":
            from falsealarm.modules.crawl import injection_targets
            targets.extend(injection_targets(data))
        elif module_name in ("js_analysis", "openapi"):
            targets.extend(self._api_targets(data))
        elif module_name == "wayback":
            targets.extend(self._archived_targets(data))
        deduped = list(dict.fromkeys(canonical_url(target) for target in targets if target))
        # Keep auto-discovered targets inside the authorised scope.
        scope = getattr(self, "_scope", None)
        if scope is not None and scope.active:
            allowed = scope.filter(deduped)
            dropped = len(deduped) - len(allowed)
            if dropped:
                self.logger.debug(f"Scope guard dropped {dropped} out-of-scope {module_name} target(s).")
            return allowed
        return deduped

    def _note_endpoints(self, target: str, data: list) -> None:
        """Tell the access module about every endpoint. It may complete the calls, for all later modules."""
        from falsealarm.core.js_endpoints import collect_api_calls

        known = vars(self.engine).setdefault("api_endpoints", {}).setdefault(target.rstrip("/"), [])
        have = {(c["method"], c["url"]) for c in known}
        known += [c for c in collect_api_calls(data) if (c["method"], c["url"]) not in have
                  and not c.get("external") and self._scope.allows(c["url"])]

    def _api_targets(self, data: list) -> list[str]:
        """Queue API calls: the URL is the target, the engine remembers the rest."""
        from falsealarm.core.js_endpoints import PARAM, safe_calls
        from falsealarm.core.utils import canonical_url

        known = vars(self.engine).setdefault("api_calls", {})
        targets = []
        calls = safe_calls(data, getattr(self.config, "test_writes", False), 10_000)
        limit = getattr(self.config, "api_calls", 50)
        if len(calls) > limit:
            self.logger.info(f"The injection checks test {limit} of {len(calls)} API calls that take input (--api-calls).")
        for call in calls[:limit]:
            url = canonical_url(call["url"].replace(PARAM, "1"))
            if call["method"] == "GET" and call.get("params"):  # tell it apart from the bare page
                url += ("&" if "?" in url else "?") + "&".join(f"{quote(p)}=1" for p in call["params"])
            calls = known.setdefault(url, [])
            if not any(c["method"] == call["method"] and c["url"] == call["url"] for c in calls):
                calls.append(call)
            targets.append(url)
        return targets

    def _cors_targets(self, module: str, data: list, default: list[str]) -> list[str]:
        """CORS headers are usually set on the API, not on the page: test a few of its endpoints."""
        if module not in ("js_analysis", "openapi"):
            return default
        from falsealarm.core.js_endpoints import PARAM, collect_api_calls

        calls = [c for c in collect_api_calls(data) if c["method"] == "GET" and not c.get("external")
                 and not changes_state(c["url"]) and self._scope.allows(c["url"])]
        return [c["url"].replace(PARAM, "1") for c in calls[:3]]

    def _archived_targets(self, data: list, limit: int = 30) -> list[str]:
        """Archived URLs with parameters on the host being scanned."""
        from falsealarm.modules.crawl import STATIC, shape

        base = self.config.target if "://" in self.config.target else f"http://{self.config.target}"
        base = urlparse(base)
        chosen: dict[str, str] = {}
        for item in data:
            url = urlparse(str(item.get("url") or ""))
            if url.hostname != base.hostname or not url.query or STATIC.search(url.path) or changes_state(url.geturl()):
                continue
            current = url._replace(scheme=base.scheme, netloc=base.netloc, fragment="").geturl()
            chosen.setdefault(shape(current), current)
        return list(chosen.values())[:limit]

    async def run_module(self, module_name: str):
        """Run a single module by name.

        Args:
            module_name: Name of the registered module to run.

        Returns:
            ModuleResult from the module's run() method, or None on error.
        """
        if module_name not in self._modules:
            self.logger.error(
                f"Module '{module_name}' not found. "
                f"Available: {', '.join(self._modules.keys())}"
            )
            return None

        module_class = self._modules[module_name]
        module = module_class(
            engine=self.engine,
            db=self.db,
            config=self.config,
            logger=self.logger,
        )

        try:
            result = await module.run(self.config.target)

            # Save result to database
            if self._scan_id and result:
                await self.db.save_result(
                    self._scan_id,
                    module_name,
                    {**result.to_dict(), "node": self.config.target},
                )

            return result

        except Exception as e:
            self.logger.error(f"Error in module '{module_name}': {e}")
            raise

    async def pause(self) -> str:
        """Pause the current scan and save state.

        Returns:
            The scan ID that can be used to resume.
        """
        if self._scan_id:
            await self.db.update_scan_status(self._scan_id, "paused")
            self.logger.info(
                f"Scan paused. Resume with: falsealarm scan --resume {self._scan_id}"
            )
            return self._scan_id
        return ""

    async def resume(self, scan_id: str) -> dict:
        """Resume a previously paused scan.

        Args:
            scan_id: The ID of the scan to resume.

        Returns:
            Combined results dict including previously saved results.
        """
        scan = await self.db.get_scan(scan_id)
        if not scan:
            self.logger.error(f"Scan '{scan_id}' not found.")
            return {}

        if scan["status"] not in ("paused", "interrupted", "running"):
            self.logger.warning(
                f"Scan '{scan_id}' has status '{scan['status']}', "
                "cannot resume."
            )
            return {}

        self._scan_id = scan_id
        await self.db.update_scan_status(scan_id, "running")
        for row in await self.db.get_results(scan_id):
            saved = row.get("data")
            if isinstance(saved, dict) and saved.get("node"):
                self._finished[f"{row['module']}:{saved['node']}"] = saved
        self.logger.info(f"Resuming scan {scan_id}: {len(self._finished)} step(s) already done.")
        return await self.run()
