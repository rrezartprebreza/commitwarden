"""Fake secrets for tests, assembled from pieces so no full token sits in the source.

That keeps `commitwarden --all` clean on this repository and keeps hosting providers'
push protection from flagging the test suite.
"""

R = "x7Kq9mZ2pL4wR8tY3vB6"  # 20 distinct characters: high entropy

AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
GITHUB_PAT = "ghp_" + (R * 2)[:36]

# rule -> (line containing the secret, the secret commitwarden should report)
TOKENS = {
    "aws-access-key-id": AWS_KEY,
    "github-pat": GITHUB_PAT,
    "github-fine-grained-pat": "github_pat_" + (R + "_") * 3 + R[:19],
    "gitlab-pat": "glpat-" + R,
    "slack-token": "xoxb-" + "1234567890-" + R,
    "stripe-key": "sk_" + "live_" + R,
    "google-api-key": "AIza" + (R * 2)[:35],
    "sendgrid-key": "SG." + (R * 2)[:22] + "." + (R * 3)[:43],
    "twilio-key": "SK" + "0123456789abcdef" * 2,
    "npm-token": "npm_" + (R * 2)[:36],
    "pypi-token": "pypi-" + "AgEIcHlwaS5vcmc" + R * 3,
    "anthropic-key": "sk-" + "ant-api03-" + R,
    "openai-key": "sk-" + "proj-" + R,
    "jwt": "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0In0" + "." + R,
}

PROVIDER_CASES = {rule: (f'value = "{tok}"', tok) for rule, tok in TOKENS.items()}
PROVIDER_CASES.update({
    "aws-secret-access-key": ("aws_secret_access_key = " + (R * 2), R * 2),
    "slack-webhook": ("url: https://hooks.slack.com/services/" + "T0ABCDEF1/B0ABCDEF2/" + R,
                      "https://hooks.slack.com/services/" + "T0ABCDEF1/B0ABCDEF2/" + R),
    "private-key-block": ("-----BEGIN " + "RSA PRIVATE KEY-----",
                          "-----BEGIN " + "RSA PRIVATE KEY-----"),
    "db-url-with-password": ("DATABASE_URL=postgres://app:" + "Hunter2pass9" + "@db:5432/app",
                             "Hunter2pass9"),
    "bearer-token": ("Authorization: Bearer " + R, R),
    "generic-assignment": ("STRIPE_SECRET_KEY=" + "x9Kq2mZ7pL4w", "x9Kq2mZ7pL4w"),
})
