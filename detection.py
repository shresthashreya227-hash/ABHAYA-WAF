
import re
from urllib.parse import unquote_plus


# ==========================================
# ABHAYA WAF - SIGNATURE-BASED DETECTION
# ==========================================

# Custom Regex rules for detecting common attacks

ATTACK_RULES = {

    "SQL Injection": [
        r"\bUNION\s+SELECT\b",
        r"\bOR\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",
        r"\bDROP\s+TABLE\b",
        r"\bINSERT\s+INTO\b",
        r"\bSLEEP\s*\("
    ],

    "Cross-Site Scripting (XSS)": [
        r"<\s*script\b",
        r"javascript\s*:",
        r"\bonerror\s*=",
        r"\bonload\s*="
    ],

    "Command Injection": [
        r";\s*(whoami|id|ls|cat|uname)\b",
        r"&&\s*(whoami|id|ls|cat|uname)\b",
        r"\|\|\s*(whoami|id|ls|cat|uname)\b"
    ],

    "Path Traversal": [
        r"\.\./",
        r"\.\.\\",
        r"%2e%2e%2f",
        r"%2e%2e%5c"
    ]
}


def normalise_input(value):
    """
    Decode URL-encoded input and convert it to lowercase.
    This helps identify some encoded attack patterns.
    """

    if value is None:
        return ""

    value = str(value)

    # Decode URL encoding repeatedly (up to 3 times)
    for _ in range(3):

        decoded = unquote_plus(value)

        if decoded == value:
            break

        value = decoded

    return value.lower()


def inspect_request(request_data):
    """
    Inspect incoming request data against custom
    Regex signatures.

    Returns:
        MALICIOUS if an attack pattern is identified.
        LEGITIMATE if no signature matches.
    """

    normalised_data = normalise_input(request_data)

    # Check each attack category
    for attack_type, patterns in ATTACK_RULES.items():

        # Check every Regex rule
        for pattern in patterns:

            if re.search(pattern, normalised_data, re.IGNORECASE):

                return {
                    "status": "MALICIOUS",
                    "attack_type": attack_type,
                    "matched_rule": pattern
                }

    # No matching attack signature found
    return {
        "status": "LEGITIMATE",
        "attack_type": None,
        "matched_rule": None
    }
