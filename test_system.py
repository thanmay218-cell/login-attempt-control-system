import os
import time
import tempfile

from login_attempt_control import LoginAttemptControl


def run_tests():

    print("\nLOGIN ATTEMPT CONTROL SYSTEM")
    print("=" * 40)

    with tempfile.TemporaryDirectory() as folder:

        database = os.path.join(folder, "test.db")

        system = LoginAttemptControl(database)

        username = "testuser"
        password = "Correct123"
        ip = "192.168.1.10"

        print("\nTEST 1: User Registration")

        system.register(username, password)

        print("\nTEST 2: Successful Login")

        result = system.login(
            username,
            password,
            ip
        )

        print("Result:", "PASS" if result else "FAIL")

        print("\nTEST 3: Failed Login Attempts")

        for attempt in range(1, 6):

            print(f"\nAttempt {attempt}")

            result = system.login(
                username,
                "WrongPassword",
                ip
            )

            print("Result:", "BLOCKED" if not result else "UNEXPECTED")

        print("\nTEST 4: Account Lock Verification")

        locked, remaining = system.check_lock(
            username,
            ip
        )

        if locked:
            print("PASS: Account successfully locked.")
            print("Remaining lock time:", remaining, "seconds")
        else:
            print("FAIL: Account was not locked.")

        print("\nTEST 5: Login During Lockout")

        result = system.login(
            username,
            password,
            ip
        )

        print(
            "PASS: Login blocked during lockout."
            if not result
            else "FAIL: Login was allowed."
        )

        print("\nTEST 6: Lockout Expiration")

        for scope, key in [
            ("username", username),
            ("ip", ip)
        ]:

            system.update_attempts(scope, key)

        conn = system.connect()
        cursor = conn.cursor()

        cursor.execute("""
            UPDATE attempts
            SET locked_until = ?
        """, (time.time() - 1,))

        conn.commit()
        conn.close()

        locked, remaining = system.check_lock(
            username,
            ip
        )

        print(
            "PASS: Lockout expired."
            if not locked
            else "FAIL: Lockout did not expire."
        )

        print("\nTEST 7: Login After Lockout")

        result = system.login(
            username,
            password,
            ip
        )

        print(
            "PASS: Login successful."
            if result
            else "FAIL: Login unsuccessful."
        )

    print("\n" + "=" * 40)
    print("ALL TESTS COMPLETED")
    print("=" * 40)


if __name__ == "__main__":
    run_tests()