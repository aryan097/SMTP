# smtp.py

# ============================================================================
# SMTP module for sending Oracle user credential emails.
# Authors: Priyaranjan, Aryan Kumar
# ============================================================================

import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart


def _format_role_summary(granted_roles=None, failed_roles=None, non_existent_roles=None):
    """
    Build a human-readable role summary from structured lists.
    """
    summary = ""

    if granted_roles:
        summary += "Successfully granted roles:\n"
        for role in granted_roles:
            summary += f"  - {role}\n"

    if failed_roles:
        summary += "\nFailed to grant roles:\n"
        for role in failed_roles:
            summary += f"  - {role}\n"

    if non_existent_roles:
        summary += "\nNon-existent roles (skipped):\n"
        for role in non_existent_roles:
            summary += f"  - {role}\n"

    return summary if summary else "No role changes."


def send_user_credentials_email(
    sender_email,
    receiver_email,
    requested_for_id,
    new_password,
    email_type,
    application_name="Oracle UAM",
    granted_roles=None,
    failed_roles=None,
    non_existent_roles=None,
    smtp_host="smtp-eu.shell.com",
    smtp_port=25,
):
    """
    Sends credential email for new user creation or password reset.

    email_type: 'new_user' | 'password_reset'
    """

    if not sender_email or not receiver_email:
        print("[WARNING] Email not sent. Missing sender or receiver email.")
        return False

    if email_type == "new_user":
        role_summary = _format_role_summary(granted_roles, failed_roles, non_existent_roles)
        subject = f"Your Oracle Account Credentials - {application_name}"
        body = f"""Hello,

Your Oracle account has been created.

Application : {application_name}
Username    : {requested_for_id}
Password    : {new_password}

Role Summary:
{role_summary}

Please change your password after first login.

Regards,
Automation Team
"""

    elif email_type == "password_reset":
        subject = f"Your Oracle Account Password Has Been Reset - {application_name}"
        body = f"""Hello,

Your Oracle account password has been reset.

Application : {application_name}
Username    : {requested_for_id}
New Password: {new_password}

Please change your password after first login.

Regards,
Automation Team
"""

    else:
        print(f"[ERROR] Unknown email type: {email_type}")
        return False

    msg = MIMEMultipart()
    msg["From"] = sender_email
    msg["To"] = receiver_email
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain"))

    try:
        with smtplib.SMTP(smtp_host, smtp_port) as server:
            server.ehlo()
            response = server.sendmail(sender_email, receiver_email, msg.as_string())

            if not response:
                print(f"[SUCCESS] Email sent to {receiver_email}")
                return True
            else:
                print(f"[ERROR] Email not accepted for: {response}")
                return False

    except smtplib.SMTPRecipientsRefused:
        print(f"[ERROR] Recipient address refused: {receiver_email}")
    except smtplib.SMTPException as e:
        print(f"[ERROR] Failed to send email to {receiver_email}: {e}")
    except Exception as e:
        print(f"[ERROR] Unexpected error while sending email: {e}")

    return False
