import requests

API_KEY = "ffa2428307c9da29ca18dbb44b871c2230fdbec3e72a336a9bc01cbacefdc7b6"

def check_virustotal(file_hash):

    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"

    headers = {
        "x-apikey": API_KEY
    }

    try:
        response = requests.get(url, headers=headers)

        if response.status_code == 200:

            data = response.json()

            stats = data["data"]["attributes"]["last_analysis_stats"]

            return {
                "malicious": stats["malicious"],
                "suspicious": stats["suspicious"],
                "undetected": stats["undetected"]
            }

        else:
            return {
                "error": f"VirusTotal lookup failed ({response.status_code})"
            }

    except Exception as error:
        return {
            "error": str(error)
        }