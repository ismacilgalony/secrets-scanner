import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    pattern: re.Pattern


def rule(id: str, name: str, pattern: str) -> Rule:
    return Rule(id, name, re.compile(pattern))


KNOWN_KEYS = [
    rule("aws-access-key", "AWS access key", r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b"),
    rule("github-token", "GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
    rule("github-fine-grained", "GitHub fine-grained token", r"\bgithub_pat_\w{82}\b"),
    rule("gitlab-token", "GitLab token", r"\bglpat-[\w-]{20,}"),
    rule("anthropic-key", "Anthropic API key", r"\bsk-ant-[\w-]{20,}"),
    rule("openai-key", "OpenAI API key", r"\bsk-(?:proj-|svcacct-)?(?!ant-)[\w-]{40,}"),
    rule("google-api-key", "Google API key", r"\bAIza[\w-]{35}(?![\w-])"),
    rule("slack-token", "Slack token", r"\bxox[abeoprs]-[A-Za-z0-9-]{20,}"),
    rule(
        "slack-webhook",
        "Slack webhook",
        r"https://hooks\.slack\.com/services/T\w{6,}/B\w{6,}/\w{20,}",
    ),
    rule("stripe-key", "Stripe live key", r"\b[sr]k_live_[A-Za-z0-9]{20,}"),
    rule("sendgrid-key", "SendGrid API key", r"\bSG\.[\w-]{22}\.[\w-]{43}(?![\w-])"),
    rule("npm-token", "npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    rule("pypi-token", "PyPI token", r"\bpypi-AgEIcHlwaS5vcmc[\w-]{50,}"),
    rule(
        "url-password",
        "Password in a URL",
        r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@]*:([^\s/@]{6,})@(?!localhost|127\.0\.0\.1|\[::1\])",
    ),
]

PRIVATE_KEY = rule(
    "private-key",
    "Private key",
    r"-----BEGIN (?:[A-Z]+ ){0,2}PRIVATE KEY(?: BLOCK)?-----",
)

SECRET_NAME = (
    r"(?i:password|passwd|secret|token|credential|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|auth[_-]?key)[\w.-]{0,20}[\"']?[ \t]*(?::=|=>|[:=])[ \t]*"
)

ASSIGNED = rule(
    "assigned-secret",
    "Secret assigned to a variable",
    SECRET_NAME + r"(?P<quote>[\"'`])(?P<secret>[^\"'`\s]{8,200})(?P=quote)",
)

ASSIGNED_UNQUOTED = rule(
    "assigned-secret",
    "Secret assigned to a variable",
    SECRET_NAME + r"(?P<secret>[^\s\"'`#,;]{8,200})(?=\s|$)",
)

RANDOM_STRING = rule(
    "random-string",
    "Random-looking string",
    r"(?P<quote>[\"'`])(?P<secret>[A-Za-z0-9+/_=-]{32,120})(?P=quote)",
)
