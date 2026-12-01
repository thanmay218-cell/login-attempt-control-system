import sqlite3
import hashlib
import secrets
import time
import logging
import argparse
import getpass


DATABASE = "login_system.db"
MAX_ATTEMPTS = 5
LOCKOUT_TIME = 15 * 60


logging.basicConfig(
    filename="security.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)


class LoginAttemptControl:

    def __init__(self, database=DATABASE):
        self.database = database
        self.create_tables()

    def connect(self):
        return sqlite3.connect(self.database)

    def create_tables(self):

        conn = self.connect()
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS attempts (
                scope TEXT,
                attempt_key TEXT,
                failed_attempts INTEGER DEFAULT 0,
                locked_until REAL DEFAULT 0,
                PRIMARY KEY(scope, attempt_key)
            )
        """)

        conn.commit()
        conn.close()

    def hash_password(self, password, salt):

        return hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            bytes.fromhex(salt),
            200000
        ).hex()

    def register(self, username, password):

        if not username.strip():
            print("Username cannot be empty.")
            return False

        if len(password) < 6:
            print("Password must contain at least 6 characters.")
            return False

        salt = secrets.token_hex(16)
        password_hash = self.hash_password(password, salt)

        try:
            conn = self.connect()
            cursor = conn.cursor()

            cursor.execute(
                "INSERT INTO users VALUES (?, ?, ?)",
                (username, salt, password_hash)
            )

            conn.commit()
            conn.close()

            print("Registration successful!")
            logging.info("New user registered: %s", username)

            return True

        except sqlite3.IntegrityError:
            print("Username already exists.")
            return False

    def get_attempts(self, scope, key):

        conn = self.connect()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT failed_attempts, locked_until
            FROM attempts
            WHERE scope = ? AND attempt_key = ?
        """, (scope, key))

        result = cursor.fetchone()
        conn.close()

        if result:
            return result

        return 0, 0

    def update_attempts(self, scope, key):

        failed, locked = self.get_attempts(scope, key)

        failed += 1

        if failed >= MAX_ATTEMPTS:
            locked = time.time() + LOCKOUT_TIME

            logging.warning(
                "LOCKOUT: %s %s locked for 15 minutes",
                scope,
                key
            )

        conn = self.connect()
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO attempts
            (scope, attempt_key, failed_attempts, locked_until)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(scope, attempt_key)
            DO UPDATE SET
            failed_attempts = excluded.failed_attempts,
            locked_until = excluded.locked_until
        """, (scope, key, failed, locked))

        conn.commit()
        conn.close()

    def reset_attempts(self, scope, key):

        conn = self.connect()
        cursor = conn.cursor()

        cursor.execute("""
            DELETE FROM attempts
            WHERE scope = ? AND attempt_key = ?
        """, (scope, key))

        conn.commit()
        conn.close()

    def check_lock(self, username, ip_address):

        current_time = time.time()

        for scope, key in [
            ("username", username),
            ("ip", ip_address)
        ]:

            failed, locked_until = self.get_attempts(scope, key)

            if locked_until > current_time:
                remaining = int(locked_until - current_time)

                return True, remaining

            if locked_until > 0 and locked_until <= current_time:
                self.reset_attempts(scope, key)

        return False, 0

    def login(self, username, password, ip_address):

        locked, remaining = self.check_lock(username, ip_address)

        if locked:
            minutes = remaining // 60
            seconds = remaining % 60

            print(
                f"Account temporarily locked. "
                f"Try again in {minutes}m {seconds}s."
            )

            logging.warning(
                "Blocked login attempt for %s from %s",
                username,
                ip_address
            )

            return False

        conn = self.connect()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT salt, password_hash
            FROM users
            WHERE username = ?
        """, (username,))

        user = cursor.fetchone()
        conn.close()

        if user:

            salt, stored_hash = user
            entered_hash = self.hash_password(password, salt)

            valid_password = secrets.compare_digest(
                entered_hash,
                stored_hash
            )

        else:
            valid_password = False

        if valid_password:

            self.reset_attempts("username", username)
            self.reset_attempts("ip", ip_address)

            print("Login successful!")

            logging.info(
                "Successful login: %s from %s",
                username,
                ip_address
            )

            return True

        self.update_attempts("username", username)
        self.update_attempts("ip", ip_address)

        failed, locked_until = self.get_attempts(
            "username",
            username
        )

        print("Invalid username or password.")

        print(
            f"Failed attempts: {failed}/{MAX_ATTEMPTS}"
        )

        if locked_until > time.time():
            print("Account locked for 15 minutes.")

        logging.warning(
            "Failed login: %s from %s",
            username,
            ip_address
        )

        return False


def main():

    parser = argparse.ArgumentParser(
        description="Login Attempt Control System"
    )

    parser.add_argument(
        "action",
        choices=["register", "login"]
    )

    parser.add_argument(
        "--username",
        required=True
    )

    parser.add_argument(
        "--ip",
        default="127.0.0.1"
    )

    args = parser.parse_args()

    system = LoginAttemptControl()

    if args.action == "register":

        password = getpass.getpass("Create password: ")
        confirm = getpass.getpass("Confirm password: ")

        if password != confirm:
            print("Passwords do not match.")
            return

        system.register(args.username, password)

    elif args.action == "login":

        password = getpass.getpass("Enter password: ")

        system.login(
            args.username,
            password,
            args.ip
        )


if __name__ == "__main__":
    main()