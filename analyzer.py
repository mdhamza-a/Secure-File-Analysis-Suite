import os
from core.signatures import FILE_SIGNATURES

EXTENSION_MAP = {
    ".jpg": "JPEG Image",
    ".jpeg": "JPEG Image",
    ".png": "PNG Image",
    ".pdf": "PDF Document",
    ".zip": "ZIP Archive",
    ".exe": "Windows Executable",
    ".gif": "GIF Image",
    ".rar": "RAR Archive"
}

def get_file_signature(file_path):
    try:
        with open(file_path, "rb") as file:
            header = file.read(8).hex().upper()

        for signature, filetype in FILE_SIGNATURES.items():
            if header.startswith(signature):
                return filetype

        return "Unknown File Type"

    except Exception as error:
        return f"Error: {error}"


def check_extension_mismatch(file_path, detected_type):
    extension = os.path.splitext(file_path)[1].lower()

    expected_type = EXTENSION_MAP.get(extension)

    if expected_type != detected_type:
        return True

    return False