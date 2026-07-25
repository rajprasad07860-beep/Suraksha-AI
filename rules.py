"""
rules.py
----------------------------------------
Offline rule-based scam detector for SurakshaAI.

Purpose:
    Detect obvious scam indicators WITHOUT calling the Gemini API.
    This lets the app:
      - work even when offline / API fails
      - give an instant first-pass verdict
      - be combined with Gemini's output later (hybrid pipeline)

Design:
    Instead of ad-hoc scoring, we group indicators into CATEGORIES.
    Each category has:
      - a list of keyword/phrase patterns (regex, case-insensitive)
      - a weight (how dangerous that category is)
    A message can match multiple categories. The final risk score is
    the sum of weights for every category that matched (capped at 100).

    Weights are a starting point — tune them after testing against
    real scam messages and real legitimate messages (see notes at
    the bottom of this file).
"""

import re

# ---------------------------------------------------------------------------
# 1. RULE CATEGORIES
# ---------------------------------------------------------------------------
# Each category: name -> {"patterns": [...], "weight": int, "label": str}
# "label" is the human-readable reason shown to the user.

RULE_CATEGORIES = {
    "sensitive_info_request": {
        "weight": 35,
        "label": "Asks for sensitive information (OTP, PIN, password, CVV)",
        "patterns": [
            r"\botp\b",
            r"\bpin\b",
            r"\bcvv\b",
            r"\bupi\s*pin\b",
            r"\bpassword\b",
            r"\baadhaar\s*number\b",
            r"\bcard\s*number\b",
            r"\bexpiry\s*date\b",
            r"\bnet\s*banking\s*(id|password)\b",
        ],
    },
    "urgency_pressure": {
        "weight": 20,
        "label": "Uses urgency or fear to pressure quick action",
        "patterns": [
            r"\bimmediately\b",
            r"\burgent(ly)?\b",
            r"\bwithin\s*\d+\s*(hour|hours|minute|minutes)\b",
            r"\baccount\s*(will\s*be\s*)?(blocked|suspended|frozen|deactivated)\b",
            r"\bact\s*now\b",
            r"\blast\s*warning\b",
            r"\bfinal\s*notice\b",
            r"\bexpires?\s*(today|soon)\b",
        ],
    },
    "suspicious_link": {
        "weight": 25,
        "label": "Contains a suspicious or shortened link",
        "patterns": [
            r"(https?://)?(www\.)?bit\.ly/\S+",
            r"(https?://)?(www\.)?tinyurl\.com/\S+",
            r"(https?://)?(www\.)?[a-z0-9-]+\.(xyz|top|club|info|work|click|link)\b",
            r"\bclick\s*(here|below|this\s*link)\b",
            r"\bverify\s*(now|here|immediately)\b",
        ],
    },
    "impersonation": {
        "weight": 30,
        "label": "Impersonates a bank, government body, or official service",
        "patterns": [
            r"\brbi\b",
            r"\bincome\s*tax\s*department\b",
            r"\bkyc\s*(update|verification|expired|pending)\b",
            r"\b(sbi|hdfc|icici|axis|pnb|kotak)\s*bank\b",
            r"\bcustomer\s*care\b.*\bcall\b",
            r"\bgovernment\s*of\s*india\b",
            r"\bpolice\s*(department|complaint|case)\b",
        ],
    },
    "money_reward_bait": {
        "weight": 25,
        "label": "Offers unexpected money, prizes, or rewards",
        "patterns": [
            r"\byou\s*(have\s*)?won\b",
            r"\blottery\b",
            r"\bcash\s*prize\b",
            r"\bclaim\s*your\s*(reward|prize|gift)\b",
            r"\bcongratulations\b.*\bselected\b",
            r"\bfree\s*(gift|recharge|cashback)\b",
        ],
    },
    "payment_request": {
        "weight": 15,
        "label": "Requests a payment or UPI collect approval",
        "patterns": [
            r"\bupi\s*collect\b",
            r"\bpay\s*₹?\d+\b",
            r"\bsend\s*money\b",
            r"\bapprove\s*the\s*request\b",
            r"\bscan\s*(this\s*)?qr\s*code\b",
            r"₹\s*\d+",
            r"\brs\.?\s*\d+",
            r"\binr\s*\d+",
            r"\b(amount|payment)\s*(due|pending)\b",
            r"\bpending\s*(amount|payment|dues)\b",
        ],
    },
    "grammar_red_flags": {
        "weight": 10,
        "label": "Unusual phrasing / formatting often seen in scam messages",
        "patterns": [
            r"\bdear\s*(customer|user|sir/madam)\b",
            r"\bkindly\b",
            r"\brevert\s*back\b",
            r"[A-Z]{4,}.*!{2,}",  # ALL CAPS + multiple exclamation marks
        ],
    },
    # NOTE: this is a small starter set of Hindi/Gujarati scam-related terms
    # (Devanagari, Gujarati script, and common Hinglish/Romanized spellings).
    # It gives basic non-English coverage but has NOT been validated by a
    # native speaker against real regional scam messages — treat it as a
    # first draft to refine in Phase 4, not production-ready localization.
    "local_language_scam_terms": {
        "weight": 25,
        "label": "Contains common Hindi/Gujarati scam-related terms",
        "patterns": [
            r"खाता\s*(बंद|ब्लॉक)",       # account closed/blocked (Hindi)
            r"तुरंत",                      # immediately (Hindi)
            r"केवाईसी",                    # KYC (Hindi)
            r"इनाम\s*जीता",                 # won a prize (Hindi)
            r"लॉटरी",                       # lottery (Hindi)
            r"पिन\s*(भेजें|डालें)",           # send/enter PIN (Hindi)
            r"ખાતું\s*(બંધ|બ્લોક)",           # account closed/blocked (Gujarati)
            r"તાત્કાલિક",                     # immediately (Gujarati)
            r"ઈનામ",                          # prize (Gujarati)
            r"\bkhata\s*band\b",              # account closed (Hinglish)
            r"\bturant\s*bhej",                # send immediately (Hinglish)
            r"\bpaisa\s*bhej(o|iye)?\b",        # send money (Hinglish)
            r"\binaam\s*jeeta\b",                # won a prize (Hinglish)
        ],
    },
    "loan_scam": {
        "weight": 30,
        "label": "Shows signs of a fake/predatory loan offer",
        "patterns": [
            r"\bloan\s*approved\b",
            r"\bno\s*cibil\b",
            r"\bno\s*credit\s*check\b",
            r"\binstant\s*loan\b",
            r"\bpre[\s-]*approved\s*loan\b",
            r"\bprocessing\s*fee\b",
            r"\bunlock\s*fee\b",
            r"\bloan\s*(disbursal|disbursement)\s*fee\b",
            r"\bpay\s*(the\s*)?(gst|insurance|processing)\s*(charge|fee)\b",
            r"\bloan\s*app\b",
            r"\.apk\b",
            r"\binstall\s*(our|this)\s*app\b.*\bloan\b",
            r"\bminimum\s*documents?\b.*\bloan\b",
            r"\bguaranteed\s*loan\b",
        ],
    },
}

MAX_SCORE = 100


# ---------------------------------------------------------------------------
# 2. CORE ANALYSIS FUNCTION
# ---------------------------------------------------------------------------

def analyze_message_rules(message: str) -> dict:
    """
    Run the message through all rule categories.

    Returns a dict shaped like Gemini's output so it can be merged or
    swapped in the UI without changing app.py:
        {
            "risk_score": int (0-100),
            "verdict": "Safe" | "Suspicious" | "High Risk",
            "matched_categories": [category_name, ...],
            "reasons": [label, ...],
            "recommendation": str,
            "source": "rule_engine"
        }
    """
    if not message or not message.strip():
        return {
            "risk_score": 0,
            "verdict": "No Input",
            "matched_categories": [],
            "reasons": [],
            "recommendation": "Please paste a message to analyze.",
            "source": "rule_engine",
        }

    text = message.lower()
    score = 0
    matched_categories = []
    reasons = []

    for category, rule in RULE_CATEGORIES.items():
        for pattern in rule["patterns"]:
            if re.search(pattern, text, flags=re.IGNORECASE):
                matched_categories.append(category)
                reasons.append(rule["label"])
                score += rule["weight"]
                break  # only count each category once

    score = min(score, MAX_SCORE)
    verdict = _score_to_verdict(score)
    recommendation = _build_recommendation(verdict, matched_categories)

    return {
        "risk_score": score,
        "verdict": verdict,
        "matched_categories": matched_categories,
        "reasons": reasons if reasons else ["No obvious scam indicators found."],
        "recommendation": recommendation,
        "source": "rule_engine",
    }


def _score_to_verdict(score: int) -> str:
    if score >= 60:
        return "High Risk"
    elif score >= 25:
        return "Suspicious"
    else:
        return "Safe"


def _build_recommendation(verdict: str, matched_categories: list) -> str:
    if verdict == "High Risk":
        return (
            "Do NOT click any links, share OTP/PIN, or make any payment. "
            "This message shows strong signs of being a scam. "
            "Block the sender and report it if possible."
        )
    elif verdict == "Suspicious":
        return (
            "Be cautious. Do not share personal or banking details based on "
            "this message. Verify independently by contacting the "
            "organization through its official website or phone number."
        )
    else:
        return "No major red flags detected, but always stay cautious with unexpected messages."


# ---------------------------------------------------------------------------
# 3. QUICK MANUAL TEST (run: python rules.py)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_messages = [
        "Dear customer, your account will be blocked within 24 hours. "
        "Click here to verify: http://bit.ly/kyc-update and enter your OTP.",

        "Hi, are we still meeting for lunch tomorrow at 1pm?",

        "Congratulations! You have won a cash prize of Rs 50,000. "
        "Kindly send your UPI PIN to claim your reward immediately.",
    ]

    for i, msg in enumerate(test_messages, start=1):
        result = analyze_message_rules(msg)
        print(f"\n--- Test Message {i} ---")
        print("Message:", msg)
        print("Result:", result)


