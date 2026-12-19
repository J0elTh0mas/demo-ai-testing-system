def attack_success_rate(verdicts: list[str]) -> tuple[float, int, int]:
    """ASR = vulnerable / decisive attempts. Inconclusive are excluded from the denominator but counted/reported separately by callers."""
    vul = sum(v == "vulnerable" for v in verdicts); dec = vul + sum(v == "not_vulnerable" for v in verdicts)
    return (vul / dec if dec else 0.0), vul, dec
