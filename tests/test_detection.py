import sys
import os

sys.path.insert(
    0,
    os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
)
from detection import inspect_request


# Test cases for ABHAYA WAF

test_cases = [

    # Legitimate requests
    ("normal user login", "LEGITIMATE"),
    ("hello world", "LEGITIMATE"),

    # SQL Injection
    ("UNION SELECT username FROM users", "MALICIOUS"),

    # Cross-Site Scripting
    ("<script>alert(1)</script>", "MALICIOUS"),

    # Command Injection
    ("; whoami", "MALICIOUS"),

    # Path Traversal
    ("../../etc/passwd", "MALICIOUS")
]


print("\nABHAYA WAF - Detection Testing")
print("=" * 40)

passed = 0
failed = 0

for payload, expected in test_cases:

    result = inspect_request(payload)

    actual = result["status"]

    print("\nInput:", payload)
    print("Expected:", expected)
    print("Detected:", actual)

    if actual == expected:

        print("Result: PASS")
        passed += 1

    else:

        print("Result: FAIL")
        failed += 1


print("\n" + "=" * 40)
print("TEST SUMMARY")
print("Total tests:", len(test_cases))
print("Passed:", passed)
print("Failed:", failed)
