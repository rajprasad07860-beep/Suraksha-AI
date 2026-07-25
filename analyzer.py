"""
analyzer.py
----------------------------------------
Handles communication with the Gemini API for scam-message analysis.

Responsibilities:
    - Load API key from .env
    - Connect to Gemini via the google-genai SDK
    - Send the message with the system prompt
    - Parse the JSON response into a consistent dict format
    - Fail gracefully (return an error dict) if anything goes wrong,
      so the Streamlit UI never crashes even without internet/API key.
"""

import os
import re
import json

from dotenv import load_dotenv

try:
    from google import genai
    _GENAI_AVAILABLE = True
except ImportError:
    _GENAI_AVAILABLE = False

from prompts import SYSTEM_PROMPT

load_dotenv()

API_KEY = os.getenv("GEMINI_API_KEY")
PLACEHOLDER_KEY = "your_gemini_api_key_here"
MODEL_NAME = "gemini-3.5-flash"

_client = None


def get_client():
    """Lazily create and cache the Gemini client."""
    global _client
    if _client is None:
        if not _GENAI_AVAILABLE:
            raise RuntimeError(
                "The 'google-genai' package is not installed. "
                "Run: pip install -r requirements.txt"
            )
        if not API_KEY or API_KEY.strip() == PLACEHOLDER_KEY:
            raise ValueError(
                "GEMINI_API_KEY not set. Add your real key to the .env file "
                "(see .env.example)."
            )
        _client = genai.Client(api_key=API_KEY)
    return _client


def analyze_with_gemini(message: str) -> dict:
    """
    Send the message to Gemini and return a structured result.

    Returns a dict:
        {
            "risk_score": int | None,
            "verdict": str,
            "reasons": list[str],
            "recommendation": str,
            "source": "gemini",
            "error": str | None
        }
    """
    if not message or not message.strip():
        return {
            "risk_score": 0,
            "verdict": "No Input",
            "reasons": [],
            "recommendation": "Please paste a message to analyze.",
            "source": "gemini",
            "error": None,
        }

    try:
        client = get_client()
        prompt = f'{SYSTEM_PROMPT}\n\nMessage to analyze:\n"""{message}"""'

        response = client.models.generate_content(
            model=MODEL_NAME,
            contents=prompt,
        )

        raw_text = (response.text or "").strip()
        cleaned = _strip_code_fences(raw_text)

        try:
            data = json.loads(cleaned)
        except json.JSONDecodeError:
            # Fallback: Gemini sometimes adds a stray sentence before/after
            # the JSON despite instructions. Try to extract just the {...} block.
            data = json.loads(_extract_json_object(cleaned))

        reasons = data.get("reason", data.get("reasons", []))
        if isinstance(reasons, str):
            reasons = [reasons]

        return {
            "risk_score": int(data.get("risk", data.get("risk_score", 0))),
            "verdict": data.get("verdict", "Unknown"),
            "reasons": reasons,
            "recommendation": data.get("recommendation", ""),
            "source": "gemini",
            "error": None,
        }

    except json.JSONDecodeError as e:
        return {
            "risk_score": None,
            "verdict": "Error",
            "reasons": [],
            "recommendation": "",
            "source": "gemini",
            "error": f"Could not parse Gemini's response as JSON: {e}",
        }
    except Exception as e:
        return {
            "risk_score": None,
            "verdict": "Error",
            "reasons": [],
            "recommendation": "",
            "source": "gemini",
            "error": str(e),
        }


def _strip_code_fences(text: str) -> str:
    """Remove ```json ... ``` or ``` ... ``` wrapping if Gemini adds it."""
    text = text.strip()
    text = re.sub(r"^```(?:json)?\s*", "", text)
    text = re.sub(r"\s*```$", "", text)
    return text.strip()


def _extract_json_object(text: str) -> str:
    """
    Extract the first {...} JSON object from a string that may contain
    stray preamble/trailing text around it. Raises json.JSONDecodeError
    (via the caller's json.loads) if no valid object is found.
    """
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end < start:
        return text  # let json.loads raise a clear error
    return text[start:end + 1]
