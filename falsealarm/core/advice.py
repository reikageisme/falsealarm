"""What a finding means and how to fix it, for the reports."""

from __future__ import annotations

# finding id or its prefix up to "-", or the module name -> (CWE, fix)
_ADVICE: dict[str, tuple[str, str]] = {
    "sqli": ("CWE-89", "Pass values as parameters of a prepared statement or through the ORM. Never build SQL by "
             "joining strings, and do not show database errors to visitors."),
    "nosqli": ("CWE-943", "Accept only strings and numbers where they are expected (reject objects such as {\"$ne\": 1}), "
               "for example with a schema validator, and do not use $where."),
    "ssti": ("CWE-1336", "Pass user input to the template as a variable. Never put it into the template's source."),
    "xss": ("CWE-79", "Escape output for the place it is written to: HTML, attribute, URL or script. Use the template "
            "engine's automatic escaping, and add a Content-Security-Policy as a second layer."),
    "lfi": ("CWE-22", "Do not build file paths from input. Look the file up by an identifier, or resolve the full path and "
            "check that it is still inside the allowed folder."),
    "cmdi": ("CWE-78", "Call the program without a shell and pass arguments as a list, or use a library instead of a "
             "command. Validate the value against a strict pattern."),
    "access-no-login": ("CWE-306", "Require a valid session on the server for this route, and return only the fields the page "
                        "needs. Hiding it in the interface protects nothing."),
    "access-other-account": ("CWE-639", "On every request, check on the server that the object belongs to the signed-in user, "
                             "for example by adding the owner to the database query. Random ids alone are not a check."),
    "access-admin": ("CWE-285", "Check the role on the server for every admin route, best in one place that covers all of them."),
    "open-redirect": ("CWE-601", "Redirect only to paths on your own site, or to hosts on a fixed list. Reject values that "
                      "start with //, /\\ or a scheme."),
    "cors-misconfig": ("CWE-942", "Compare the Origin header with a fixed list of exact origins. Do not echo it back, do not "
                       "allow null, and enable credentials only for origins you control."),
    "graphql-introspection": ("CWE-200", "Turn introspection off in production unless the API is meant to be public. "
                              "Check authorization in every resolver either way."),
    "js-secret": ("CWE-798", "Revoke the key first: everyone who opened the site has it. Keep secrets on the server and let "
                  "the browser call your own API. Keys meant to be public need referrer or domain limits."),
    "missing-security-headers": ("CWE-693", "Set the listed headers in the web server or framework. Start with "
                                 "Strict-Transport-Security, X-Content-Type-Options and Content-Security-Policy."),
    "tls-invalid": ("CWE-295", "Install a certificate that is current, issued for this host name and sent with its "
                    "intermediate certificates."),
    "tls-expiring": ("CWE-298", "Renew the certificate and automate the renewal."),
    "no-https": ("CWE-319", "Redirect every HTTP request to HTTPS, then add Strict-Transport-Security."),
    "cookie-flags": ("CWE-1004", "Set HttpOnly, Secure and SameSite=Lax (or Strict) on session cookies."),
    "websocket-origin": ("CWE-1385", "Check the Origin header during the WebSocket handshake, or require a token that "
                         "another site cannot read."),
    "api-docs-exposed": ("CWE-200", "If the API is not public, put its documentation behind authentication."),
}


def advice_for(finding_id: str, module: str) -> tuple[str, str]:
    """(CWE, how to fix it), or two empty strings."""
    return _ADVICE.get(finding_id) or _ADVICE.get(finding_id.split("-")[0]) or _ADVICE.get(module) or ("", "")
