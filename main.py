from core.analyzer import (
    get_file_signature,
    check_extension_mismatch
)

from core.hashing import generate_hashes

from core.risk_engine import calculate_risk

from intelligence.virustotal import check_virustotal

from monitoring.monitor import (
    add_baseline,
    check_integrity
)


# =========================
# USER INPUT
# =========================

file_path = input("Enter file path: ")


# =========================
# FILE ANALYSIS
# =========================

detected_type = get_file_signature(file_path)

mismatch = check_extension_mismatch(
    file_path,
    detected_type
)


# =========================
# HASH GENERATION
# =========================

hashes = generate_hashes(file_path)


# =========================
# RISK CALCULATION
# =========================

score, level, warnings = calculate_risk(
    file_path,
    mismatch,
    detected_type
)


# =========================
# VIRUSTOTAL LOOKUP
# =========================

vt_result = check_virustotal(
    hashes["SHA256"]
)


# =========================
# FILE INTEGRITY CHECK
# =========================

integrity_status = check_integrity(
    file_path,
    hashes["SHA256"]
)


# =========================
# REPORT SECTION
# =========================

print("\n=== FILE ANALYSIS REPORT ===")

print(f"Detected Type: {detected_type}")

if mismatch:
    print("WARNING: Extension mismatch detected!")
else:
    print("Extension matches detected file type.")


# =========================
# HASH REPORT
# =========================

print("\n=== FILE HASHES ===")

for algorithm, hash_value in hashes.items():
    print(f"{algorithm}: {hash_value}")


# =========================
# THREAT ANALYSIS
# =========================

print("\n=== THREAT ANALYSIS ===")

print(f"Risk Score: {score}")
print(f"Threat Level: {level}")

print("\nWarnings:")

if warnings:
    for warning in warnings:
        print(f"- {warning}")
else:
    print("No suspicious indicators detected.")


# =========================
# VIRUSTOTAL ANALYSIS
# =========================

print("\n=== VIRUSTOTAL ANALYSIS ===")

if "error" in vt_result:
    print(vt_result["error"])

else:
    print(f"Malicious Engines: {vt_result['malicious']}")
    print(f"Suspicious Engines: {vt_result['suspicious']}")
    print(f"Undetected Engines: {vt_result['undetected']}")


# =========================
# FILE INTEGRITY STATUS
# =========================

print("\n=== FILE INTEGRITY STATUS ===")

print(f"Integrity Status: {integrity_status}")

if integrity_status == "NEW FILE":

    add_baseline(
        file_path,
        hashes["SHA256"]
    )

    print("Baseline hash stored.")

elif integrity_status == "MODIFIED":

    print("WARNING: File has been modified!")

else:
    print("File integrity verified.")