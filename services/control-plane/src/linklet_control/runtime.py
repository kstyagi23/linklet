import asyncio
import logging
import smtplib
import ssl
import time
from email.message import EmailMessage

from sqlalchemy import delete, or_, select

from .crypto import PASSWORDS, KeyStore, random_token
from .db import Database, lock_organization
from .models import MailMessage, Organization, RateLimit
from .planner import maintenance
from .settings import Settings

logger = logging.getLogger("linklet")


class Runtime:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.keys = KeyStore(settings)
        self.db = Database(settings)
        self.dummy_password_hash = PASSWORDS.hash(random_token())
        self.worker_running = False

    def maintain(self):
        with self.db.sessions() as session:
            organizations = list(session.scalars(select(Organization.id)))
        for organization_id in organizations:
            with self.db.sessions.begin() as session:
                lock_organization(session, organization_id)
                maintenance(session, self, organization_id)
        with self.db.sessions.begin() as session:
            session.execute(delete(RateLimit).where(RateLimit.window_start < time.time() - 3600))

    def deliver_mail(self):
        if self.settings.environment != "production":
            return
        for _ in range(20):
            with self.db.sessions.begin() as session:
                now = time.time()
                message = session.scalar(
                    select(MailMessage)
                    .where(
                        MailMessage.sent_at.is_(None),
                        MailMessage.expires_at > now,
                        MailMessage.attempts < 10,
                        or_(MailMessage.claimed_until.is_(None), MailMessage.claimed_until <= now),
                    )
                    .order_by(MailMessage.created_at, MailMessage.id)
                    .with_for_update(skip_locked=True)
                    .limit(1)
                )
                if message is None:
                    return
                lease = now + 120
                message.claimed_until = lease
                message.attempts += 1
                message_id, recipient, encrypted_token = (
                    message.id,
                    message.recipient,
                    message.encrypted_token,
                )
            mail = EmailMessage()
            mail["From"] = self.settings.smtp_from
            mail["To"] = recipient
            mail["Subject"] = "Verify your Linklet email address"
            mail.set_content(
                "Use this single-use verification token in Linklet Console before it expires:\n\n"
                + self.keys.unseal(encrypted_token)
                + "\n\nOrganization approval is a separate step.\n"
            )
            success = False
            try:
                context = ssl.create_default_context()
                transport = smtplib.SMTP_SSL if self.settings.smtp_ssl else smtplib.SMTP
                kwargs = {
                    "timeout": 10,
                    **({"context": context} if self.settings.smtp_ssl else {}),
                }
                with transport(
                    self.settings.smtp_host, self.settings.smtp_port, **kwargs
                ) as client:
                    if not self.settings.smtp_ssl:
                        client.starttls(context=context)
                    if self.settings.smtp_username:
                        client.login(
                            self.settings.smtp_username,
                            self.settings.smtp_password.get_secret_value()
                            if self.settings.smtp_password
                            else "",
                        )
                    client.send_message(mail)
                success = True
            except (smtplib.SMTPException, OSError):
                logger.warning('{"event":"smtp_delivery_failed"}')
            with self.db.sessions.begin() as session:
                message = session.scalar(
                    select(MailMessage).where(MailMessage.id == message_id).with_for_update()
                )
                if message is not None and message.claimed_until == lease:
                    message.claimed_until = None if success else time.time() + 60
                    if success:
                        message.sent_at = time.time()
                        message.encrypted_token = ""

    async def periodic(self, stop: asyncio.Event):
        mail_tick = 0
        while not stop.is_set():
            try:
                await asyncio.to_thread(self.maintain)
                if mail_tick % 15 == 0:
                    await asyncio.to_thread(self.deliver_mail)
                mail_tick += 1
            except Exception:
                logger.error('{"event":"maintenance_failed"}')
            try:
                await asyncio.wait_for(stop.wait(), timeout=1)
            except TimeoutError:
                pass
