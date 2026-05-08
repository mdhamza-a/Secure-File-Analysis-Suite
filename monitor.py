import json
import os

DATABASE_FILE = "database/baseline_hashes.json"


def load_database():

    if not os.path.exists(DATABASE_FILE):
        return {}

    with open(DATABASE_FILE, "r") as file:
        return json.load(file)


def save_database(data):

    with open(DATABASE_FILE, "w") as file:
        json.dump(data, file, indent=4)


def add_baseline(file_path, sha256_hash):

    database = load_database()

    database[file_path] = sha256_hash

    save_database(database)


def check_integrity(file_path, current_hash):

    database = load_database()

    if file_path not in database:
        return "NEW FILE"

    original_hash = database[file_path]

    if original_hash == current_hash:
        return "UNCHANGED"

    return "MODIFIED"