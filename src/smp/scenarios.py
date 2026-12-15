import re
from typing import Any

VERSIONS: tuple[int, ...] = (1, 2)

ACCEPT_2 = ["ACCEPTED", "ACCEPTED"]
ACCEPT_4 = ["ACCEPTED", "ACCEPTED", "ACCEPTED", "ACCEPTED"]
REPLAY = ["ACCEPTED", "REJECTED ReplayError", "ACCEPTED", "REJECTED ReplayError"]

ATTACKS: tuple[dict[str, Any], ...] = (
    {
        "id": "normal",
        "title": "Normal exchange",
        "proxy": None,
        "messages": 2,
        "explain": "No attacker. Both messages should be delivered.",
        "expected": {1: {"bob": ACCEPT_2}, 2: {"bob": ACCEPT_2}},
        "why": {1: "Signed and encrypted; delivered.", 2: "Authenticated encryption; delivered."},
    },
    {
        "id": "passive",
        "title": "Passive eavesdropper",
        "proxy": "passive",
        "messages": 2,
        "explain": "The attacker reads every frame but changes nothing. It should only ever see ciphertext.",
        "expected": {1: {"bob": ACCEPT_2}, 2: {"bob": ACCEPT_2}},
        "why": {1: "Keystream encryption hides the text.", 2: "ChaCha20 hides the text."},
    },
    {
        "id": "tamper",
        "title": "Tamper: flip one ciphertext bit",
        "proxy": "tamper",
        "messages": 2,
        "explain": "The attacker flips one bit of each ciphertext.",
        "expected": {1: {"bob": ["REJECTED HashMismatchError"] * 2}, 2: {"bob": ["REJECTED TagMismatchError"] * 2}},
        "why": {1: "The SHA-256 hash no longer matches.", 2: "The Poly1305 tag no longer verifies."},
    },
    {
        "id": "forge",
        "title": "Tamper and fix up the checksum",
        "proxy": "forge",
        "messages": 2,
        "explain": "The attacker flips a bit and then recomputes whatever integrity value it can without any keys.",
        "expected": {1: {"bob": ["REJECTED BadSignatureError"] * 2}, 2: {"bob": ["REJECTED TagMismatchError"] * 2}},
        "why": {
            1: "A plain hash is public: the attacker fixes it, and only the RSA signature catches the change.",
            2: "The tag is keyed by the session: without the key the attacker cannot forge it.",
        },
    },
    {
        "id": "replay",
        "title": "Replay",
        "proxy": "replay",
        "messages": 2,
        "explain": "The attacker forwards every message twice. Originals arrive, copies must be refused.",
        "expected": {1: {"bob": REPLAY}, 2: {"bob": REPLAY}},
        "why": {1: "Sequence number and nonce cache.", 2: "Sequence number; each key is used once."},
    },
    {
        "id": "leak",
        "title": "Key leak after message 2",
        "proxy": "record",
        "messages": 4,
        "leak_after": 2,
        "explain": "The attacker records the whole session. After message 2 Alice's current key is stolen (simulated compromise). Which messages can the attacker now read?",
        "expected": {
            1: {"bob": ACCEPT_4, "attacker": ["DECRYPTED", "DECRYPTED", "DECRYPTED", "DECRYPTED"]},
            2: {"bob": ACCEPT_4, "attacker": ["LOCKED", "LOCKED", "DECRYPTED", "DECRYPTED"]},
        },
        "why": {
            1: "One session key protects everything: past and future messages are exposed.",
            2: "The key ratchet is one-way: earlier messages stay locked. Later ones are exposed until a fresh handshake.",
        },
        "plaintext_allowed": True,
    },
)

ATTACK_IDS: tuple[str, ...] = tuple(a["id"] for a in ATTACKS)

SCENARIOS: dict[str, dict[str, Any]] = {
    "full": {"title": "Full demo", "attacks": ATTACK_IDS},
    **{a["id"]: {"title": a["title"], "attacks": (a["id"],)} for a in ATTACKS},
}

PROXY_PORTS: dict[str, int] = {"passive": 9101, "tamper": 9102, "forge": 9103, "replay": 9104, "record": 9105}

STAGE_RE = re.compile(r"## STAGE (v[12]-[a-z]+)\b")
PLAINTEXT_RE = re.compile(r"\[v[12]-[a-z]+\]")


def attack(attack_id: str) -> dict[str, Any]:
    for item in ATTACKS:
        if item["id"] == attack_id:
            return item
    raise KeyError(attack_id)


def stage_id(version: int, attack_id: str) -> str:
    return f"v{version}-{attack_id}"


def stages_for(scenario: str) -> list[dict[str, Any]]:
    stages = []
    for attack_id in SCENARIOS[scenario]["attacks"]:
        item = attack(attack_id)
        for version in VERSIONS:
            stages.append(
                {
                    "id": stage_id(version, attack_id),
                    "attack": attack_id,
                    "version": version,
                    "title": item["title"],
                    "explain": item["explain"],
                    "why": item["why"][version],
                    "expected_bob": list(item["expected"][version]["bob"]),
                    "expected_attacker": list(item["expected"][version].get("attacker", [])),
                    "plaintext_allowed": bool(item.get("plaintext_allowed", False)),
                }
            )
    return stages
