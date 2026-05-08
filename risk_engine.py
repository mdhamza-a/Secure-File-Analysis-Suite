def calculate_risk(file_path, mismatch, detected_type):

    score = 0
    warnings = []

    # Extension mismatch
    if mismatch:
        score += 50
        warnings.append("Extension mismatch detected")

    # Executable detection
    if detected_type == "Windows Executable":
        score += 30
        warnings.append("Executable file detected")

    # Unknown file type
    if detected_type == "Unknown File Type":
        score += 40
        warnings.append("Unknown or suspicious file signature")

    # Threat Level
    if score >= 70:
        level = "HIGH RISK"

    elif score >= 40:
        level = "MEDIUM RISK"

    else:
        level = "LOW RISK"

    return score, level, warnings