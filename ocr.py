"""
ocr.py
----------------------------------------
Extracts text from screenshots (SMS/WhatsApp/email screenshots) so they can
be run through the same analysis pipeline as pasted text.

Uses Tesseract OCR (offline, no internet/API needed) via pytesseract —
consistent with the project's "offline-first" design goal.
"""

from PIL import Image, ImageOps, ImageFilter

try:
    import pytesseract
    _OCR_AVAILABLE = True
except ImportError:
    _OCR_AVAILABLE = False


class OCRError(Exception):
    """Raised when OCR cannot be performed (missing dependency, bad image, etc.)."""
    pass


def is_ocr_available() -> bool:
    """Check whether OCR can actually run (library + tesseract binary present)."""
    return ocr_status()[0]


def ocr_status() -> tuple[bool, str]:
    """
    Like is_ocr_available(), but also returns a human-readable reason —
    so the UI can tell the user WHICH of the two separate dependencies
    (the pytesseract Python package vs. the Tesseract system binary)
    is actually missing, instead of a generic "not available" message.
    """
    if not _OCR_AVAILABLE:
        return False, (
            "The 'pytesseract' Python package is not installed. "
            "Run: pip install -r requirements.txt"
        )
    try:
        version = pytesseract.get_tesseract_version()
        return True, f"OK (Tesseract version {version})"
    except Exception as e:
        return False, (
            "The pytesseract package is installed, but the Tesseract OCR "
            "engine (a separate system program, not a pip package) could "
            "not be found. Install it for your OS — see README.md 'Setup' "
            "step 3 — and make sure it's on your system PATH. "
            f"(Underlying error: {e})"
        )


def extract_text_from_image(image_file) -> str:
    """
    Extract text from an uploaded image (screenshot).

    Args:
        image_file: a file-like object (e.g. from st.file_uploader) or a path.

    Returns:
        Extracted text (str). Empty string if nothing readable was found.

    Raises:
        OCRError: if OCR dependencies are missing or the image can't be read.
    """
    if not _OCR_AVAILABLE:
        raise OCRError(
            "OCR is not available: the 'pytesseract' package is not installed. "
            "Run: pip install -r requirements.txt"
        )

    try:
        image = Image.open(image_file)
    except Exception as e:
        raise OCRError(f"Could not open image file: {e}")

    try:
        processed = _preprocess_for_ocr(image)
        text = pytesseract.image_to_string(processed)
        return text.strip()
    except pytesseract.TesseractNotFoundError:
        raise OCRError(
            "The Tesseract OCR engine is not installed on this system. "
            "See README.md for install instructions (it's a separate system "
            "package, not just a pip package)."
        )
    except Exception as e:
        raise OCRError(f"OCR failed to process the image: {e}")


def _preprocess_for_ocr(image: Image.Image) -> Image.Image:
    """
    Basic preprocessing to improve OCR accuracy on phone screenshots:
    convert to grayscale, boost contrast slightly, and sharpen.
    Screenshots are usually clean already, so this stays light-touch.
    """
    image = image.convert("L")  # grayscale
    image = ImageOps.autocontrast(image)
    image = image.filter(ImageFilter.SHARPEN)
    return image


if __name__ == "__main__":
    # Quick self-test: generate a synthetic "screenshot" with known text
    # and confirm OCR can read it back correctly.
    from PIL import ImageDraw, ImageFont
    import io

    test_text = "Dear customer your account will be BLOCKED. Send OTP now."

    img = Image.new("RGB", (700, 100), color="white")
    draw = ImageDraw.Draw(img)
    draw.text((10, 30), test_text, fill="black")

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)

    print("OCR available:", is_ocr_available())
    extracted = extract_text_from_image(buf)
    print("Extracted text:", repr(extracted))
    print("Match check:", "OTP" in extracted and "BLOCKED" in extracted.upper())
