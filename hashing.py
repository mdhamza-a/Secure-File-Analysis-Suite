import hashlib

def generate_hashes(file_path):
    md5_hash = hashlib.md5()
    sha256_hash = hashlib.sha256()

    try:
        with open(file_path, "rb") as file:

            while chunk := file.read(4096):
                md5_hash.update(chunk)
                sha256_hash.update(chunk)

        return {
            "MD5": md5_hash.hexdigest(),
            "SHA256": sha256_hash.hexdigest()
        }

    except Exception as error:
        return {
            "Error": str(error)
        }