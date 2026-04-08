# oracle_processing.py

# ============================================================================
# Oracle Processing module for handling Oracle user requests.
# Processes requests to create, modify, reset passwords, lock/unlock, and delete users.
# Authors: Priyaranjan, Aryan Kumar
# ============================================================================

import re
import random
import string

from oracle_db import execute_oracle_post, execute_oracle_get
from api_client import get_oracle_request, update_task
from config import get_config_op
from smtp import send_user_credentials_email
from audit_logger import (
    save_input_payload,
    append_audit_record,
    format_exception,
)

# ---------------------------------------------------
# TESTING SWITCHES
# ---------------------------------------------------

USE_LOCAL_TEST_PAYLOAD = False  # True = bypass GET API and use local payload below

# ---------------------------------------------------
# PASSWORD GENERATION
# ---------------------------------------------------

def generate_password(length=15):

    if length < 15:
        raise ValueError("Password length must be at least 15 characters.")

    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    special = "!@#$%^&*()-_=+[]{}|;:,.<>?"

    all_chars = upper + lower + digits + special

    # Ensure at least one character from each category
    password = [
        random.choice(upper),
        random.choice(lower),
        random.choice(digits),
        random.choice(special)
    ]

    # Fill the rest of the password
    password += random.choices(all_chars, k=length - 4)

    # Shuffle to avoid predictable pattern
    random.shuffle(password)

    return ''.join(password)

# ---------------------------------------------------
# EMAIL NOTIFICATION
# ---------------------------------------------------

def notify_user_credentials(config, receiver_email, username, password, action,
                            granted_roles=None, failed_roles=None, non_existent_roles=None):

    sender_email = config.get("sender_email")

    if not sender_email or not receiver_email:
        print("[WARNING] Email not sent. Missing sender or receiver email.")
        return False

    normalized_action = action.strip().lower()

    if normalized_action in ("create_user", "user creation", "add user"):
        email_type = "new_user"
    elif normalized_action == "password reset":
        email_type = "password_reset"
    else:
        print(f"[WARNING] Unknown action '{action}'. Email not sent.")
        return False

    try:
        send_user_credentials_email(
            sender_email=sender_email,
            receiver_email=receiver_email,
            requested_for_id=username,
            new_password=password,
            email_type=email_type,
            application_name=config.get("application_name", "Oracle UAM"),
            granted_roles=granted_roles,
            failed_roles=failed_roles,
            non_existent_roles=non_existent_roles,
        )
        print(f"[INFO] Credentials email sent to {receiver_email}.")
        return True

    except Exception as e:
        print(f"[ERROR] Failed to send credentials email to {receiver_email}: {e}")
        return False

# ---------------------------------------------------
# USER CREATION
# ---------------------------------------------------

def create_user(config, requested_for_id, user_to_mirror, requested_for_email, action):

    def user_exists():
        sql = f"SELECT username FROM dba_users WHERE username = UPPER('{requested_for_id}')"
        result = execute_oracle_get(config, sql)
        return bool(result)

    def get_profile_to_mirror():
        sql = f"SELECT profile FROM dba_users WHERE username = UPPER('{user_to_mirror}')"
        result = execute_oracle_get(config, sql)
        return result[0][0] if result else "DAS_STD_PROFILE"

    def get_roles_to_mirror(user_to_mirror):
        sql = f"SELECT granted_role FROM dba_role_privs WHERE grantee = UPPER('{user_to_mirror}')"
        result = execute_oracle_get(config, sql)
        return [row[0] for row in result] if result else []

    def is_role_already_granted(role, user):
        sql = f"SELECT 1 FROM dba_role_privs WHERE grantee = UPPER('{user}') AND granted_role = UPPER('{role}')"
        result = execute_oracle_get(config, sql)
        return bool(result)

    def role_exists(role):
        sql = f"SELECT role FROM dba_roles WHERE role = UPPER('{role}')"
        result = execute_oracle_get(config, sql)
        return bool(result)

    def grant_roles_to_user(roles, target_user, successfully_granted, failed_to_grant, non_existent_roles):
        for role in roles:
            if not role_exists(role):
                print(f"[WARNING] Role '{role}' does not exist. Skipping.")
                non_existent_roles.append(role)
                continue

            if is_role_already_granted(role, target_user):
                print(f"[INFO] Role '{role}' already granted to '{target_user}'. Skipping.")
                continue

            try:
                grant_sql = f'GRANT "{role}" TO "{target_user}"'
                execute_oracle_post(config, grant_sql)
                print(f"[SUCCESS] Granted role '{role}' to '{target_user}'.")
                successfully_granted.append(role)
            except Exception as e:
                print(f"[ERROR] Failed to grant role '{role}' to '{target_user}': {e}")
                failed_to_grant.append(role)

    try:
        role_summary_text = ""

        if user_exists():
            role_summary_text = f"User '{requested_for_id}' already exists. No action taken."
            print(role_summary_text)
            return role_summary_text

        else:
            # Get profile and roles from mirror user
            profile = get_profile_to_mirror()
            roles_to_grant = get_roles_to_mirror(user_to_mirror)
            print(f"[INFO] Using profile '{profile}' from user '{user_to_mirror}'.")

            # Generate password
            password_for_creation_newuser = generate_password()

            # Create user
            sql = f'''
            CREATE USER "{requested_for_id}" IDENTIFIED BY "{password_for_creation_newuser}"
            DEFAULT TABLESPACE USERS
            TEMPORARY TABLESPACE "TEMP"
            PROFILE "{profile}"
            '''
            execute_oracle_post(config, sql)

            # Confirm creation
            if user_exists():
                print(f"[SUCCESS] User '{requested_for_id}' created successfully.")

                # Get current roles of the new user (should be empty or default)
                current_roles_before = get_roles_to_mirror(requested_for_id)
                user_to_mirror_roles = get_roles_to_mirror(user_to_mirror)

                roles_to_grant = list(set(user_to_mirror_roles) - set(current_roles_before))

                successfully_granted = []
                failed_to_grant = []
                non_existent_roles = []

                print(f"[INFO] Current roles before assignment for '{requested_for_id}': {current_roles_before}")
                print(f"[INFO] Roles of mirror user '{user_to_mirror}': {user_to_mirror_roles}")
                print(f"[INFO] Roles to grant to '{requested_for_id}': {roles_to_grant}")

                # Grant roles from mirror user
                if roles_to_grant:
                    print(f"[INFO] Granting roles from '{user_to_mirror}' to '{requested_for_id}'...")
                    grant_roles_to_user(roles_to_grant, requested_for_id, successfully_granted, failed_to_grant, non_existent_roles)

                    # Prepare role summary
                    role_summary_text = (
                        f"Successfully Granted Roles: {successfully_granted}\n"
                        f"Failed to Grant Roles: {failed_to_grant}\n"
                        f"Non-existent Roles: {non_existent_roles}"
                    )

                else:
                    print(f"[INFO] No roles found for mirror user '{user_to_mirror}'.")

                notify_user_credentials(
                    config, requested_for_email, requested_for_id,
                    password_for_creation_newuser, action,
                    granted_roles=successfully_granted,
                    failed_roles=failed_to_grant,
                    non_existent_roles=non_existent_roles
                )
                return role_summary_text
            else:
                print(f"[WARNING] User '{requested_for_id}' creation not confirmed in DBA_USERS.")

    except Exception as e:
        role_summary_text = f"[ERROR] Error creating user '{requested_for_id}' or assigning roles: {e}"
        print(role_summary_text)
        return role_summary_text

# ---------------------------------------------------
# PASSWORD UPDATE
# ---------------------------------------------------

def update_user_password(config, requested_for_id, requested_for_email, action, Unlock_option):
    new_password = generate_password()
    print(f"[INFO] Generated new password for '{requested_for_id}': {new_password}")

    # Step 1: Validate login existence
    validation_query = f"SELECT username FROM dba_users WHERE username = UPPER('{requested_for_id}')"
    result = execute_oracle_get(config, validation_query)

    try:
        # Check if user exists in result
        if result and any(row[0] == requested_for_id.upper() for row in result):
            # Update password
            alter_sql = f'ALTER USER "{requested_for_id}" IDENTIFIED BY "{new_password}"'
            execute_oracle_post(config, alter_sql)
            print(f"[SUCCESS] Password updated for user '{requested_for_id}'.")

            # Send credentials email
            notify_user_credentials(
                config,
                requested_for_email,
                requested_for_id,
                new_password,
                action,
                granted_roles=None,
                failed_roles=None,
                non_existent_roles=None
            )

            # Unlock account if needed
            if Unlock_option:
                Unlock_Account(
                    config=config,
                    username=requested_for_id,
                    lock=True,
                    unlock=True,
                    password_reset_option="No",
                    requested_for_email=requested_for_email
                )

            role_summary_text = f"Password updated for user '{requested_for_id}'."
        else:
            role_summary_text = "User does not exist."
            print(role_summary_text)
            return role_summary_text
    except Exception as e:
        role_summary_text = f"[ERROR] Failed to update password for '{requested_for_id}': {e}"
        print(role_summary_text)
        return role_summary_text

    return role_summary_text

# ---------------------------------------------------
# ACCOUNT LOCK / UNLOCK
# ---------------------------------------------------

def Unlock_Account(config, username, lock, unlock, password_reset_option, requested_for_email):
    validation_query = f"SELECT username FROM dba_users WHERE username = UPPER('{username}')"
    result = execute_oracle_get(config, validation_query)

    try:
        if result and any(row[0] == username.upper() for row in result):
            actions = []

            if lock:
                execute_oracle_post(config, f'ALTER USER "{username}" ACCOUNT LOCK')
                print(f"User '{username}' has been locked.")
                actions.append("locked")

            if unlock:
                execute_oracle_post(config, f'ALTER USER "{username}" ACCOUNT UNLOCK')
                print(f"User '{username}' has been unlocked.")
                actions.append("unlocked")

                if password_reset_option.strip().lower() == "yes":
                    print(f"[INFO] Password reset requested for '{username}'.")
                    update_user_password(
                        config,
                        username,
                        requested_for_email,
                        action="password reset",
                        Unlock_option=False
                    )
                    actions.append("password reset")

            role_summary_text = f"User '{username}' has been " + ", ".join(actions) + "."
        else:
            role_summary_text = "User does not exist."
            print(role_summary_text)
            return role_summary_text

    except Exception as e:
        role_summary_text = f"[ERROR] Failed to update account for '{username}': {e}"
        print(role_summary_text)
        return role_summary_text

    return role_summary_text

# ---------------------------------------------------
# USER ROLE MODIFICATION
# ---------------------------------------------------

def modify_user(config, username, user_to_mirror, requested_for_email):

    def user_exists():
        sql = f"SELECT username FROM dba_users WHERE username = UPPER('{username}')"
        return bool(execute_oracle_get(config, sql))

    def get_current_roles(user):
        sql = (
            f"SELECT granted_role FROM dba_role_privs "
            f"WHERE grantee = UPPER('{user}')"
        )
        result = execute_oracle_get(config, sql)
        return [row[0] for row in result] if result else []

    def get_roles_to_mirror(user):
        return get_current_roles(user)

    def role_exists(role):
        sql = f"SELECT role FROM dba_roles WHERE role = UPPER('{role}')"
        return bool(execute_oracle_get(config, sql))

    try:
        if not user_exists():
            return f"[ERROR] User '{username}' does not exist. Aborting modification."

        current_roles_before = get_current_roles(username)
        mirror_roles = get_roles_to_mirror(user_to_mirror)

        roles_to_grant = list(set(mirror_roles) - set(current_roles_before))

        failed_to_grant = []
        non_existent_roles = []

        for role in roles_to_grant:
            if not role_exists(role):
                non_existent_roles.append(role)
                continue

            sql = f'GRANT "{role}" TO "{username}"'

            try:
                execute_oracle_post(config, sql)

            except Exception as e:
                failed_to_grant.append(role)
                print(f"[ERROR] Failed to grant role '{role}' to '{username}': {e}")

        current_roles_after = get_current_roles(username)

        return (
            f"Provisioning Summary for user '{username}':\n"
            f"- Existing roles before modification: {current_roles_before}\n"
            f"- User to mirror roles: {mirror_roles}\n"
            f"- Existing roles after modification: {current_roles_after}\n"
            f"- Failed to provision roles: {failed_to_grant}\n"
            f"- Non-existent roles: {non_existent_roles}\n"
        )

    except Exception as e:
        msg = f"[ERROR] Error modifying user '{username}': {e}"
        print(msg)
        return msg

# ---------------------------------------------------
# DELETE USER
# ---------------------------------------------------

def drop_user(config, username):
    validation_query = f"SELECT username FROM dba_users WHERE username = UPPER('{username}')"
    result = execute_oracle_get(config, validation_query)

    try:
        # Check if username exists in the result
        if result and any(row[0] == username.upper() for row in result):
            # Execute SQL to drop user
            execute_oracle_post(config, f'DROP USER "{username}" CASCADE')
            role_summary_text = f"User '{username}' dropped successfully."
        else:
            role_summary_text = "User does not exist."
            print(role_summary_text)
            return role_summary_text
    except Exception as e:
        role_summary_text = f"[ERROR] Failed to delete '{username}': {e}"
        print(role_summary_text)
        return role_summary_text

    return role_summary_text

# ---------------------------------------------------
# CONFIG RESOLUTION
# ---------------------------------------------------

def get_config(db_name):
    cfg = get_config_op(db_name)

    if not cfg:
        print(f"[ERROR] No config found for DBName: {db_name}")
        return None

    return cfg["oracle_connection"]["default"]

# ---------------------------------------------------
# MAIN PROCESSING FUNCTION
# ---------------------------------------------------

def oracle_req_process():

    if USE_LOCAL_TEST_PAYLOAD:
        list_req = [{
            "id": "TEST123",
            "DBName": "OMNISAFE",
            "Status": "Active",
            "RITM": "RITM_TEST_1",
            "ReqPayload": {
                "requested_for": "Test User (TST001)",
                "business_justification": "Local test payload",
                "sh_request_type": "User Creation",
                "sh_account_type": "Database",
                "sh_user_to_mirror": "Mirror User (MIRROR1)",
                "requested_for_id": "TST001",
                "requested_for_email": "test.user@shell.com",
                "task_number": "TEST123",
            },
        }]
        print("[INFO] Using local mock payload (USE_LOCAL_TEST_PAYLOAD=True)")

    else:
        list_req = get_oracle_request()

    if not list_req:
        print("[INFO] No requests retrieved from the GET API. Exiting.")
        return

    # ---------------------------------------------------
    # PROCESS EACH REQUEST
    # ---------------------------------------------------

    for req in list_req:
        ServiceName = req.get("ServerName")
        print("ServiceName is ", ServiceName)
        if ServiceName == "TESH957P":
            db_name = "ST-COMPLIANCE_STAGING_AND_REPORTING1"
        elif ServiceName == "TWSH383P":
            db_name = "ST-DSPAM1"
        else:
            db_name = req.get("DBName")

        print("db_name is =", db_name)
        payload = req.get("ReqPayload", {}) or {}
        ritm = req.get("RITM")
        status_in = req.get("Status")

        task_number = (
            payload.get("task_number") or req.get("id") or "UNKNOWN_TASK"
        )

        input_file = save_input_payload("audit/inputs", task_number, req)

        append_audit_record(
            "audit",
            {
                "event": "RECEIVED",
                "task_number": task_number,
                "ritm": ritm,
                "db_name": db_name,
                "status_in_payload": status_in,
                "input_file": input_file,
            },
        )

        action = payload.get("sh_request_type")
        requested_for_id = payload.get("requested_for_id")
        requested_for_email = payload.get("requested_for_email")

        config = get_config(db_name)

        if not config:
            role_summary_text = f"No DB config found for DBName={db_name}"
            final_status = "Fail"

            update_task(
                task_number,
                final_status,
                ritm,
                role_summary=role_summary_text,
            )

            append_audit_record(
                "audit",
                {
                    "event": "COMPLETED",
                    "task_number": task_number,
                    "ritm": ritm,
                    "db_name": db_name,
                    "action": action,
                    "final_status": final_status,
                    "role_summary": role_summary_text,
                    "input_file": input_file,
                },
            )

            continue

        user_to_mirror_raw = payload.get("sh_user_to_mirror", "") or ""
        match = re.search(r"\((.*?)\)", user_to_mirror_raw)
        user_to_mirror = match.group(1) if match else user_to_mirror_raw

        password_reset_option = payload.get("sh_password_reset")
        unlock_option = payload.get("sh_unlock_account")

        oracle_post_success = False
        role_summary_text = None
        error_info = None

        try:
            if action in ("Add User", "User Creation"):
                role_summary_text = create_user(
                    config,
                    requested_for_id,
                    user_to_mirror,
                    requested_for_email,
                    action,
                )
                oracle_post_success = role_summary_text is not None and not str(role_summary_text).startswith("[ERROR]")

            elif action in ("User Modification", "Modify User"):
                role_summary_text = modify_user(
                    config,
                    requested_for_id,
                    user_to_mirror,
                    requested_for_email,
                )
                oracle_post_success = True

            elif action == "Password Reset":
                role_summary_text = update_user_password(
                    config,
                    requested_for_id,
                    requested_for_email,
                    action,
                    unlock_option,
                )
                oracle_post_success = True

            elif action == "Unlock Account":
                role_summary_text = Unlock_Account(
                    config,
                    requested_for_id,
                    True,
                    True,
                    password_reset_option,
                    requested_for_email,
                )
                oracle_post_success = True

            elif action in ("Deactivate/Delete User", "Delete User"):
                role_summary_text = drop_user(config, requested_for_id)
                oracle_post_success = True

            else:
                role_summary_text = f"Unknown action: {action}"
                oracle_post_success = False

        except Exception as e:
            error_info = format_exception(e)
            role_summary_text = f"[ERROR] Exception while processing: {e}"
            print(role_summary_text)

        finally:
            final_status = "Pass" if oracle_post_success else "Fail"
            print(f"[AUDIT] Completed Task={task_number} Status={final_status}")

            update_task(
                task_number,
                final_status,
                ritm,
                role_summary=role_summary_text,
            )

            append_audit_record(
                "audit",
                {
                    "event": "COMPLETED",
                    "task_number": task_number,
                    "ritm": ritm,
                    "db_name": db_name,
                    "action": action,
                    "final_status": final_status,
                    "role_summary": role_summary_text,
                    "error": error_info,
                    "input_file": input_file,
                },
            )
