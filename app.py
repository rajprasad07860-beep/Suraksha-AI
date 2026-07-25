"""
app.py
----------------------------------------
Streamlit UI for SurakshaAI.

Tabs:
    1. Analyze Text       - paste an SMS/WhatsApp/email message
    2. Analyze Screenshot - upload a screenshot, OCR extracts the text
    3. Call Transcript     - paste a transcript of a suspicious phone call
    4. History              - past analyses on this device (SQLite)
    5. Community Reports     - crowd-reported scam messages (SQLite, local demo)

All analysis modes funnel through the same rule engine + Gemini pipeline.

IMPORTANT (Streamlit state pattern used here):
    Analysis results are stored in st.session_state, not just rendered
    inside the `if <analyze button clicked>` block. This is deliberate:
    Streamlit reruns the ENTIRE script on every interaction, and a button's
    "clicked" value is only True on the exact rerun it was clicked. Any
    button nested inside another button's if-block (e.g. "Submit report"
    inside "Analyze") would vanish on the next click if we didn't persist
    state this way. Splitting "compute once" from "render every rerun"
    avoids that class of bug.
"""

import re

import streamlit as st

from rules import analyze_message_rules
from analyzer import analyze_with_gemini
from ocr import extract_text_from_image, is_ocr_available, ocr_status, OCRError
import database as db

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="SurakshaAI - Scam Message Detector",
    page_icon="🛡️",
    layout="centered",
)

db.init_db()

st.title("🛡️ SurakshaAI")
st.write("**Financial Safety for Rural India** — check if a message, screenshot, or call might be a scam.")

VERDICT_STYLE = {
    "Safe": st.success,
    "Suspicious": st.warning,
    "High Risk": st.error,
}


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def display_result(title: str, result: dict):
    st.subheader(title)

    if result.get("error"):
        st.error(f"⚠️ Could not complete AI analysis: {result['error']}")
        st.caption("Tip: check your internet connection and GEMINI_API_KEY in .env")
        return

    verdict = result.get("verdict", "Unknown")
    risk = result.get("risk_score")

    if risk is not None:
        c1, c2 = st.columns([1, 2])
        with c1:
            st.metric("Risk Score", f"{risk}/100")
        with c2:
            st.progress(min(max(risk, 0), 100) / 100)

    style_fn = VERDICT_STYLE.get(verdict, st.info)
    style_fn(f"**Verdict: {verdict}**")

    reasons = result.get("reasons", [])
    if reasons:
        st.write("**Why:**")
        for r in reasons:
            st.write(f"- {r}")

    recommendation = result.get("recommendation")
    if recommendation:
        st.info(f"**What to do:** {recommendation}")


def _escape_markdown(text: str) -> str:
    """
    Escape markdown special characters so user-submitted content (community
    reports, history messages) displays as plain text instead of being
    interpreted as markdown formatting (headings, bullets, bold, etc.).
    Not a security fix (Streamlit already blocks raw HTML/script execution
    by default) — this is purely so one user's pasted scam message can't
    visually break the layout for others browsing the same list.
    """
    for ch in ["\\", "`", "*", "_", "{", "}", "[", "]", "(", ")", "#", "+", "-", "!", ">", "|"]:
        text = text.replace(ch, "\\" + ch)
    return text


def read_aloud_button(text: str, key: str):
    """
    Accessibility feature: reads the recommendation aloud using the
    browser's built-in text-to-speech (Web Speech API). Runs entirely
    client-side — no external API, no internet call, no extra Python
    dependency. Helpful for elderly/low-literacy users.

    Security note: the text passed here can originate from Gemini's
    response, which is ultimately influenced by user-pasted content —
    so it must be treated as untrusted. We use json.dumps() to produce
    a properly escaped JS string literal (handles quotes, backslashes,
    angle brackets, unicode, everything) and inject it via a <script>
    block rather than splicing it into an inline HTML attribute, which
    avoids the class of bug where a stray character breaks out of the
    attribute and injects arbitrary markup/script.
    """
    import json as _json

    element_id = f"read-aloud-btn-{key}"
    js_safe_text = _json.dumps(text)  # safe JS string literal, fully escaped
    # Defense in depth: json.dumps() protects the JS string syntax, but the
    # HTML parser tokenizes <script> content BEFORE JS ever runs — it looks
    # for the literal sequence "</script" (case-insensitively) regardless of
    # JS string context. Escape the slash so the HTML parser can't be tricked
    # into ending the script block early even if the text contains it in any
    # letter-case variant (e.g. </ScRiPt>).
    js_safe_text = re.sub(r"</script", "<\\/script", js_safe_text, flags=re.IGNORECASE)

    components_html = f"""
        <button id="{element_id}" style="
            background-color:#0d6efd;color:white;border:none;
            padding:8px 16px;border-radius:6px;cursor:pointer;font-size:14px;
        ">🔊 Read result aloud</button>
        <script>
            (function() {{
                var btn = document.getElementById("{element_id}");
                if (btn) {{
                    btn.addEventListener("click", function() {{
                        var msg = new SpeechSynthesisUtterance({js_safe_text});
                        msg.lang = "en-IN";
                        window.speechSynthesis.cancel();
                        window.speechSynthesis.speak(msg);
                    }});
                }}
            }})();
        </script>
    """
    st.components.v1.html(components_html, height=50)


def compute_analysis(message: str, use_ai: bool, section_key: str):
    """Runs rule engine (+ optionally Gemini), saves to history, stores in session_state."""
    rule_result = analyze_message_rules(message)

    gemini_result = None
    if use_ai:
        with st.spinner("Asking Gemini AI..."):
            gemini_result = analyze_with_gemini(message)

    try:
        db.add_history_entry(message, rule_result, gemini_result)
        st.session_state.pop(f"history_error_{section_key}", None)
    except Exception as e:
        st.session_state[f"history_error_{section_key}"] = str(e)

    st.session_state[f"analysis_{section_key}"] = {
        "message": message,
        "rule_result": rule_result,
        "gemini_result": gemini_result,
    }


def render_analysis(section_key: str):
    """Renders whatever analysis is currently stored for this section, every rerun."""
    data = st.session_state.get(f"analysis_{section_key}")
    if not data:
        return

    rule_result = data["rule_result"]
    gemini_result = data["gemini_result"]
    message = data["message"]

    st.divider()
    display_result("⚙️ Rule-Based Analysis (Offline, Instant)", rule_result)

    if gemini_result is not None:
        st.divider()
        display_result("🤖 Gemini AI Analysis", gemini_result)

    top_result = gemini_result if (gemini_result and not gemini_result.get("error")) else rule_result
    if top_result.get("recommendation"):
        st.divider()
        read_aloud_button(
            f"Verdict: {top_result.get('verdict')}. {top_result.get('recommendation')}",
            key=section_key,
        )

    err = st.session_state.get(f"history_error_{section_key}")
    if err:
        st.caption(f"(Could not save to history: {err})")

    if rule_result.get("verdict") in ("Suspicious", "High Risk"):
        with st.expander("🚩 Report this message to the community"):
            category = st.selectbox(
                "Type of scam",
                ["OTP/KYC Scam", "Lottery/Reward Scam", "Fake Bank Call", "UPI Payment Scam", "Other"],
                key=f"cat_{section_key}",
            )
            note = st.text_input("Any extra note (optional)", key=f"note_{section_key}")
            if st.button("Submit report", key=f"submit_{section_key}"):
                try:
                    db.add_community_report(message, category=category, reporter_note=note)
                    st.success("Thanks — this has been added to the community report list.")
                except Exception as e:
                    st.error(f"Could not submit report: {e}")


# ---------------------------------------------------------------------------
# Tabs
# ---------------------------------------------------------------------------

tab_text, tab_screenshot, tab_call, tab_history, tab_community = st.tabs(
    ["📝 Analyze Text", "🖼️ Analyze Screenshot", "📞 Call Transcript", "🕘 History", "👥 Community Reports"]
)

# --- Tab 1: Analyze Text -----------------------------------------------
with tab_text:
    message = st.text_area(
        "Paste the message here:",
        height=150,
        placeholder="e.g. Dear customer, your account will be blocked within 24 hours...",
        key="text_input",
    )
    col1, col2 = st.columns([2, 1])
    with col1:
        analyze_clicked = st.button("🔍 Analyze Message", use_container_width=True, type="primary", key="analyze_text_btn")
    with col2:
        use_ai_text = st.checkbox("Use Gemini AI", value=True, key="use_ai_text")

    if analyze_clicked:
        if not message.strip():
            st.warning("Please paste a message first.")
        else:
            compute_analysis(message, use_ai_text, section_key="text")

    render_analysis("text")

# --- Tab 2: Analyze Screenshot -------------------------------------------
with tab_screenshot:
    st.write("Upload a screenshot of a suspicious SMS, WhatsApp message, or email.")

    ocr_ok, ocr_reason = ocr_status()
    if not ocr_ok:
        st.error(f"⚠️ OCR is not available: {ocr_reason}")
    else:
        uploaded_image = st.file_uploader(
            "Upload screenshot (PNG, JPG, JPEG)", type=["png", "jpg", "jpeg"], key="screenshot_upload"
        )
        use_ai_screenshot = st.checkbox("Use Gemini AI", value=True, key="use_ai_screenshot")

        if uploaded_image is not None:
            st.image(uploaded_image, caption="Uploaded screenshot", use_container_width=True)

            if st.button("🔍 Extract Text", type="primary", key="extract_btn"):
                try:
                    with st.spinner("Reading text from image..."):
                        extracted_text = extract_text_from_image(uploaded_image)
                    st.session_state["ocr_extracted_text"] = extracted_text
                    if not extracted_text.strip():
                        st.warning(
                            "No readable text was found in this image. Try a clearer, "
                            "less blurry screenshot, or paste the text manually in the "
                            "'Analyze Text' tab."
                        )
                except OCRError as e:
                    st.error(f"⚠️ {e}")
                    st.session_state.pop("ocr_extracted_text", None)

            if "ocr_extracted_text" in st.session_state and st.session_state["ocr_extracted_text"].strip():
                edited_text = st.text_area(
                    "Extracted text (editable — fix any OCR mistakes before analyzing):",
                    value=st.session_state["ocr_extracted_text"],
                    height=120,
                    key="ocr_text_editor",
                )
                if st.button("✅ Confirm & Run Analysis", key="confirm_ocr_btn"):
                    compute_analysis(edited_text, use_ai_screenshot, section_key="screenshot")

    render_analysis("screenshot")

# --- Tab 3: Call Transcript ------------------------------------------------
with tab_call:
    st.write(
        "Paste a transcript of a suspicious phone call (type what the caller said, "
        "as closely as you can remember or as written down)."
    )
    transcript = st.text_area(
        "Call transcript:",
        height=150,
        placeholder="e.g. Caller said: 'This is from your bank, your account has been "
        "compromised, please share the OTP you just received to secure it...'",
        key="call_transcript_input",
    )
    col1, col2 = st.columns([2, 1])
    with col1:
        analyze_call_clicked = st.button("🔍 Analyze Transcript", use_container_width=True, type="primary", key="analyze_call_btn")
    with col2:
        use_ai_call = st.checkbox("Use Gemini AI", value=True, key="use_ai_call")

    if analyze_call_clicked:
        if not transcript.strip():
            st.warning("Please paste a transcript first.")
        else:
            compute_analysis(transcript, use_ai_call, section_key="call")

    render_analysis("call")

# --- Tab 4: History ---------------------------------------------------------
with tab_history:
    st.write("Your past analyses on this device.")
    history_rows = db.get_history(limit=50)

    if not history_rows:
        st.info("No history yet. Analyze a message to see it here.")
    else:
        if st.button("🗑️ Clear History"):
            db.clear_history()
            st.rerun()

        for row in history_rows:
            verdict = row.get("gemini_verdict") or row.get("rule_verdict") or "Unknown"
            icon = {"Safe": "🟢", "Suspicious": "🟡", "High Risk": "🔴"}.get(verdict, "⚪")
            safe_preview = _escape_markdown(row["message"][:60])
            with st.expander(f"{icon} {verdict} — {row['created_at']} — {safe_preview}..."):
                st.write(f"**Message:** {_escape_markdown(row['message'])}")
                st.write(f"**Rule engine:** {row['rule_score']}/100 ({row['rule_verdict']})")
                if row.get("gemini_score") is not None:
                    st.write(f"**Gemini AI:** {row['gemini_score']}/100 ({row['gemini_verdict']})")

# --- Tab 5: Community Reports -----------------------------------------------
with tab_community:
    st.write(
        "Scam messages reported by users of this app. Search to see if a message "
        "you received has already been flagged by someone else."
    )
    st.caption(
        "⚠️ Demo note: reports are stored locally on this instance of the app. "
        "A real community feature (shared across all users everywhere) needs a "
        "hosted database — see README.md's roadmap notes."
    )

    search_term = st.text_input("Search reported scams by keyword:", key="community_search")
    if search_term.strip():
        results = db.search_community_reports(search_term.strip())
    else:
        results = db.get_community_reports(limit=30)

    if not results:
        st.info("No community reports yet." if not search_term else "No matches found.")
    else:
        for row in results:
            with st.expander(f"🚩 {row['category']} — {row['created_at']}"):
                st.write(f"**Message:** {_escape_markdown(row['message'])}")
                if row.get("reporter_note"):
                    st.write(f"**Note:** {_escape_markdown(row['reporter_note'])}")

st.divider()
st.caption("SurakshaAI — Built for the Maverick Effect Challenge")
