
import os
import smtplib
from email.message import EmailMessage


def send_otp_email(receiver_email, otp):

    sender_email = os.environ.get("EMAIL_ADDRESS")
    app_password = os.environ.get("EMAIL_APP_PASSWORD")

    if not sender_email or not app_password:
        raise RuntimeError("Email credentials are not configured.")

    message = EmailMessage()
    message["Subject"] = "BCA Alumni Connect - Email Verification"
    message["From"] = sender_email
    message["To"] = receiver_email

    message.set_content(f"""
Hello,

Thank you for registering with BCA Alumni Connect.

Your email verification OTP is: {otp}

This OTP is valid for 5 minutes.

If you did not request this verification, please ignore this email.

Regards,
BCA Alumni Connect
PSGR Krishnammal College for Women
""")

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
        server.login(sender_email, app_password)
        server.send_message(message)
