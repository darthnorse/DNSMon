import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional, List, Dict, Tuple
import httpx

from sqlalchemy import select as sa_select

from .database import async_session_maker
from .geoip import get_geoip
from .models import AlertRule, NotificationChannel
from .utils import validate_url_safety, async_validate_url_safety, split_csv, category_in, category_set

logger = logging.getLogger(__name__)

# HTTP timeout for all notification requests (seconds)
HTTP_TIMEOUT = 10.0

# Message length limits per channel
MESSAGE_LIMITS = {
    'telegram': 4096,
    'discord': 2000,
    'pushover': 1024,
    'ntfy': 4096,
    'webhook': None,  # No limit
}

DEFAULT_TEMPLATE = """Alert: {rule_name} ({count} queries)
{query_list}"""


@dataclass
class AlertContext:
    """Context for rendering alert templates"""
    domain: str
    client_ip: str
    client_hostname: Optional[str]
    rule_name: str
    server_name: str
    timestamp: str
    query_type: str
    status: str
    count: int
    # Batch fields
    query_list: str = ""  # One query per line: "domain - client"
    domains: str = ""  # Comma-separated list of domains
    clients: str = ""  # Comma-separated list of clients (IP or hostname)
    countries: str = ""  # Comma-separated matched country codes (match_countries rules)
    answer_ips: str = ""  # Comma-separated answer IPs in the matched countries
    categories: str = ""  # Comma-separated matched categories (match_categories rules)


class NotificationSender(ABC):
    """Base class for notification senders"""

    channel_type: str = ""

    async def send(self, message: str, config: dict) -> Tuple[bool, Optional[str]]:
        """Send notification with standard error handling. Subclasses override _send."""
        try:
            return await self._send(message, config)
        except httpx.TimeoutException:
            return False, "Request timed out"
        except Exception as e:
            return False, str(e)

    @abstractmethod
    async def _send(self, message: str, config: dict) -> Tuple[bool, Optional[str]]:
        """Implementation-specific send logic. May raise httpx exceptions."""
        pass

    @abstractmethod
    def validate_config(self, config: dict) -> List[str]:
        """Returns list of validation errors, empty if valid"""
        pass


class TelegramSender(NotificationSender):
    """Telegram notification sender using HTTP API"""
    channel_type = "telegram"

    async def _send(self, message: str, config: dict) -> Tuple[bool, Optional[str]]:
        bot_token = config.get('bot_token')
        chat_id = config.get('chat_id')

        if not bot_token or not chat_id:
            return False, "Missing bot_token or chat_id"

        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            response = await client.post(
                f"https://api.telegram.org/bot{bot_token}/sendMessage",
                json={"chat_id": chat_id, "text": message}
            )
            if response.status_code == 200:
                return True, None
            else:
                return False, f"HTTP {response.status_code}: {response.text[:200]}"

    def validate_config(self, config: dict) -> List[str]:
        errors = []
        if not config.get('bot_token'):
            errors.append('bot_token is required')
        if not config.get('chat_id'):
            errors.append('chat_id is required')
        return errors


class PushoverSender(NotificationSender):
    """Pushover notification sender"""
    channel_type = "pushover"

    async def _send(self, message: str, config: dict) -> Tuple[bool, Optional[str]]:
        app_token = config.get('app_token')
        user_key = config.get('user_key')

        if not app_token or not user_key:
            return False, "Missing app_token or user_key"

        data = {
            "token": app_token,
            "user": user_key,
            "message": message,
        }
        if config.get('priority') not in (None, ''):
            data["priority"] = int(config['priority'])
        if config.get('sound'):
            data["sound"] = config['sound']
        if config.get('title'):
            data["title"] = config['title']

        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            response = await client.post(
                "https://api.pushover.net/1/messages.json",
                data=data
            )
            if response.status_code == 200:
                return True, None
            else:
                return False, f"HTTP {response.status_code}: {response.text[:200]}"

    def validate_config(self, config: dict) -> List[str]:
        errors = []
        if not config.get('app_token'):
            errors.append('app_token is required')
        if not config.get('user_key'):
            errors.append('user_key is required')
        priority = config.get('priority')
        if priority is not None and priority != '':
            try:
                if not (-2 <= int(priority) <= 2):
                    errors.append('priority must be between -2 and 2')
            except (ValueError, TypeError):
                errors.append('priority must be a number between -2 and 2')
        return errors


class NtfySender(NotificationSender):
    """Ntfy notification sender"""
    channel_type = "ntfy"

    async def _send(self, message: str, config: dict) -> Tuple[bool, Optional[str]]:
        server_url = config.get('server_url', 'https://ntfy.sh').rstrip('/')
        topic = config.get('topic')

        if not topic:
            return False, "Missing topic"

        safety_err = await async_validate_url_safety(server_url)
        if safety_err:
            return False, safety_err

        headers = {}
        if config.get('priority'):
            headers["Priority"] = str(config['priority'])
        if config.get('title'):
            headers["Title"] = config['title']
        if config.get('auth_token'):
            headers["Authorization"] = f"Bearer {config['auth_token']}"

        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            response = await client.post(
                f"{server_url}/{topic}",
                content=message,
                headers=headers
            )
            if response.status_code == 200:
                return True, None
            else:
                return False, f"HTTP {response.status_code}: {response.text[:200]}"

    def validate_config(self, config: dict) -> List[str]:
        errors = []
        if not config.get('topic'):
            errors.append('topic is required')
        server_url = config.get('server_url', '')
        if server_url:
            safety_err = validate_url_safety(server_url)
            if safety_err:
                errors.append(safety_err)
        priority = config.get('priority')
        if priority is not None and priority != '':
            try:
                if not (1 <= int(priority) <= 5):
                    errors.append('priority must be between 1 and 5')
            except (ValueError, TypeError):
                errors.append('priority must be a number between 1 and 5')
        return errors


class DiscordSender(NotificationSender):
    """Discord webhook notification sender"""
    channel_type = "discord"

    async def _send(self, message: str, config: dict) -> Tuple[bool, Optional[str]]:
        webhook_url = config.get('webhook_url')
        if not webhook_url:
            return False, "Missing webhook_url"

        safety_err = await async_validate_url_safety(webhook_url)
        if safety_err:
            return False, safety_err

        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            response = await client.post(
                webhook_url,
                json={"content": message}
            )
            if response.status_code in (200, 204):
                return True, None
            else:
                return False, f"HTTP {response.status_code}: {response.text[:200]}"

    def validate_config(self, config: dict) -> List[str]:
        errors = []
        webhook_url = config.get('webhook_url', '')
        if not webhook_url:
            errors.append('webhook_url is required')
        elif not (webhook_url.startswith('https://discord.com/api/webhooks/') or
                  webhook_url.startswith('https://discordapp.com/api/webhooks/')):
            errors.append('Invalid Discord webhook URL')
        return errors


class WebhookSender(NotificationSender):
    """Generic webhook notification sender"""
    channel_type = "webhook"

    async def _send(self, message: str, config: dict) -> Tuple[bool, Optional[str]]:
        url = config.get('url')
        if not url:
            return False, "Missing url"

        safety_err = await async_validate_url_safety(url)
        if safety_err:
            return False, safety_err

        method = config.get('method', 'POST').upper()
        headers = config.get('headers', {}).copy()
        headers.setdefault('Content-Type', 'application/json')

        body = {
            "message": message,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "dnsmon"
        }

        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            if method == 'GET':
                response = await client.get(url, headers=headers, params={"message": message})
            else:
                response = await client.request(method, url, json=body, headers=headers)

            if response.status_code < 400:
                return True, None
            else:
                return False, f"HTTP {response.status_code}: {response.text[:200]}"

    def validate_config(self, config: dict) -> List[str]:
        errors = []
        url = config.get('url', '')
        if not url:
            errors.append('url is required')
        elif not url.startswith(('http://', 'https://')):
            errors.append('url must start with http:// or https://')
        else:
            safety_err = validate_url_safety(url)
            if safety_err:
                errors.append(safety_err)
        method = config.get('method', 'POST').upper()
        if method not in ('GET', 'POST', 'PUT'):
            errors.append('method must be GET, POST, or PUT')
        return errors


SENDERS: Dict[str, NotificationSender] = {
    'telegram': TelegramSender(),
    'pushover': PushoverSender(),
    'ntfy': NtfySender(),
    'discord': DiscordSender(),
    'webhook': WebhookSender(),
}


def render_template(template: Optional[str], context: AlertContext) -> str:
    """Render a message template with the given context"""
    if not template:
        template = DEFAULT_TEMPLATE

    # Replace all variables with safe defaults for None values
    replacements = {
        '{domain}': context.domain or '',
        '{client_ip}': context.client_ip or '',
        '{client_hostname}': context.client_hostname or 'unknown',
        '{rule_name}': context.rule_name or '',
        '{server_name}': context.server_name or '',
        '{timestamp}': context.timestamp or '',
        '{query_type}': context.query_type or '',
        '{status}': context.status or '',
        '{count}': str(context.count),
        '{query_list}': context.query_list or f"{context.domain} - {context.client_ip}",
        '{domains}': context.domains or context.domain or '',
        '{clients}': context.clients or context.client_ip or '',
        '{countries}': context.countries,
        '{answer_ips}': context.answer_ips,
        '{categories}': context.categories,
    }

    message = template
    for var, value in replacements.items():
        message = message.replace(var, value)

    return message


def truncate_message(message: str, channel_type: str) -> str:
    """Truncate message to fit channel limits"""
    limit = MESSAGE_LIMITS.get(channel_type)
    if limit and len(message) > limit:
        return message[:limit - 15] + "... [truncated]"
    return message


class NotificationService:
    """Service for sending notifications to all enabled channels"""

    def __init__(self, classification_service=None):
        # Injected, not imported, for the same reason as in AlertEngine.
        self._classification_service = classification_service

    @staticmethod
    def _update_channel_status(channel: NotificationChannel, success: bool, error: Optional[str]) -> None:
        now = datetime.now(timezone.utc)
        if success:
            channel.last_success_at = now
            channel.last_error = None
            channel.last_error_at = None
            channel.consecutive_failures = 0
        else:
            channel.last_error = error
            channel.last_error_at = now
            channel.consecutive_failures += 1

    async def _send_to_all_channels(
        self,
        build_context,
        log_label: str = "notification",
    ) -> Dict[int, bool]:
        """Send to all enabled channels using a per-channel context builder.

        Args:
            build_context: callable(channel) -> AlertContext
            log_label: label for log messages (e.g. "notification", "batch alert (5 queries)")
        """
        results: Dict[int, bool] = {}

        async with async_session_maker() as session:
            stmt = sa_select(NotificationChannel).where(NotificationChannel.enabled == True)
            result = await session.execute(stmt)
            channels = result.scalars().all()

            for channel in channels:
                sender = SENDERS.get(channel.channel_type)
                if not sender:
                    logger.warning(f"Unknown channel type: {channel.channel_type}")
                    results[channel.id] = False
                    continue

                try:
                    context = build_context(channel)
                    message = render_template(channel.message_template, context)
                    message = truncate_message(message, channel.channel_type)

                    success, error = await sender.send(message, channel.config)
                    results[channel.id] = success
                    self._update_channel_status(channel, success, error)
                    if success:
                        logger.info(f"Sent {log_label} to channel {channel.name}")
                    else:
                        logger.warning(f"Failed to send to channel {channel.name}: {error}")

                except Exception as e:
                    logger.error(f"Error sending to channel {channel.name}: {e}")
                    self._update_channel_status(channel, False, str(e))
                    results[channel.id] = False

            await session.commit()

        return results

    async def send_alert(self, context: AlertContext) -> Dict[int, bool]:
        """Send alert to all enabled notification channels."""
        return await self._send_to_all_channels(lambda _channel: context, "notification")

    @staticmethod
    def _country_matches(query, wanted: List[str]) -> Dict[str, List[str]]:
        """Matched country -> answer IPs, for one query.

        The query stores which countries its answers fell in, not which address was in
        which, so the IPs are looked up again. A replaced database can leave a country
        with no IPs; the country is still reported.
        """
        matched = {code: [] for code in wanted if code in (query.answer_countries or ())}
        if not matched:
            return matched
        geoip = get_geoip()
        for ip in dict.fromkeys(map(str, query.answer_ips or ())):
            info = geoip.lookup(ip)
            if info and info.country in matched:
                matched[info.country].append(ip)
        return matched

    @classmethod
    def _matches_per_query(cls, queries: List, rule: AlertRule) -> List[Dict[str, List[str]]]:
        wanted = split_csv(rule.match_countries)
        return [cls._country_matches(q, wanted) for q in queries]

    @staticmethod
    def _country_suffix(matches: Dict[str, List[str]]) -> str:
        parts = [f"{code}: {', '.join(ips)}" if ips else code for code, ips in matches.items()]
        return f" ({'; '.join(parts)})" if parts else ""

    @classmethod
    def _query_line(cls, domain: str, client: str, matches: Dict[str, List[str]],
                    category: Optional[str] = None) -> str:
        tag = f" [{category}]" if category else ""
        return f"{domain} - {client}{tag}{cls._country_suffix(matches)}"

    async def _rule_categories(self, queries: List, rule: AlertRule) -> Dict[str, str]:
        """domain -> category for the batch, limited to the rule's categories.

        Looked up again rather than handed over by the alert engine, like the
        country IPs; a failure only drops the tags, never the alert."""
        wanted = category_set(rule.match_categories)
        if not wanted or not self._classification_service:
            return {}
        try:
            async with async_session_maker() as session:
                found = await self._classification_service.resolve_categories(
                    session, (q.domain for q in queries))
        except Exception as e:
            logger.error(f"Category lookup for alert '{rule.name}' failed; sending without categories: {e}",
                         exc_info=True)
            return {}
        return {d: c for d, c in found.items() if category_in(c, wanted)}

    def _build_batch_context(self, queries: List, rule: AlertRule,
                             matches_per_query: List[Dict[str, List[str]]],
                             dedupe: bool = False,
                             categories: Optional[Dict[str, str]] = None,
                             tag_categories: bool = False) -> AlertContext:
        """Build alert context from a batch of queries.

        Args:
            queries: List of matching queries
            rule: The alert rule that matched
            matches_per_query: Country matches aligned with queries
            dedupe: If True, only include unique domain-client pairs. If False, include all.
            categories: domain -> matched category, from _rule_categories
            tag_categories: If True, each query line also shows its matched category.
        """
        categories = categories or {}
        line_categories = categories if tag_categories else {}
        first_query = queries[0]
        matched_countries = dict.fromkeys(code for m in matches_per_query for code in m)
        matched_ips = dict.fromkeys(ip for m in matches_per_query for ips in m.values() for ip in ips)

        if dedupe:
            # A pair's repeats can resolve elsewhere, so its one line carries all of their matches.
            pair_matches: Dict[Tuple[str, str], Dict[str, List[str]]] = {}
            domains = []
            clients = []
            seen_domains = set()
            seen_clients = set()

            for q, matches in zip(queries, matches_per_query):
                client_display = q.client_hostname or q.client_ip
                merged = pair_matches.setdefault((q.domain, client_display), {})
                for code, ips in matches.items():
                    merged[code] = list(dict.fromkeys(merged.get(code, []) + ips))

                if q.domain and q.domain not in seen_domains:
                    seen_domains.add(q.domain)
                    domains.append(q.domain)
                if client_display and client_display not in seen_clients:
                    seen_clients.add(client_display)
                    clients.append(client_display)
            query_lines = [self._query_line(domain, client, merged, line_categories.get(domain))
                           for (domain, client), merged in pair_matches.items()]
        else:
            # Include all queries (with duplicates)
            query_lines = []
            domains = []
            clients = []
            for q, matches in zip(queries, matches_per_query):
                client_display = q.client_hostname or q.client_ip
                query_lines.append(self._query_line(q.domain, client_display, matches, line_categories.get(q.domain)))
                if q.domain:
                    domains.append(q.domain)
                clients.append(client_display)

        return AlertContext(
            domain=first_query.domain,
            client_ip=first_query.client_ip,
            client_hostname=first_query.client_hostname,
            rule_name=rule.name,
            server_name=first_query.server,
            timestamp=first_query.timestamp.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z") if first_query.timestamp else "",
            query_type=first_query.query_type or "",
            status=first_query.status or "",
            count=len(queries),
            query_list="\n".join(query_lines),
            domains=", ".join(domains),
            clients=", ".join(clients),
            countries=", ".join(matched_countries),
            answer_ips=", ".join(matched_ips),
            categories=", ".join(dict.fromkeys(categories[q.domain] for q in queries if q.domain in categories)),
        )

    async def send_batch_alert(self, queries: List, rule: AlertRule) -> Dict[int, bool]:
        """Send batched alert for multiple queries to all enabled channels."""
        if not queries:
            return {}

        # Built per channel on the event loop, so the database lookups are done only once.
        matches_per_query = self._matches_per_query(queries, rule)
        categories = await self._rule_categories(queries, rule)

        def build_context(channel: NotificationChannel) -> AlertContext:
            config = channel.config or {}
            return self._build_batch_context(queries, rule, matches_per_query,
                                             dedupe=config.get('dedupe_domains', False),
                                             categories=categories,
                                             tag_categories=config.get('category_tags', False))

        return await self._send_to_all_channels(build_context, f"batch alert ({len(queries)} queries)")

    async def send_to_channel(self, channel_id: int, context: AlertContext) -> Tuple[bool, Optional[str]]:
        """Send alert to a specific channel. Returns (success, error_message)"""

        async with async_session_maker() as session:
            stmt = sa_select(NotificationChannel).where(NotificationChannel.id == channel_id)
            result = await session.execute(stmt)
            channel = result.scalar_one_or_none()

            if not channel:
                return False, "Channel not found"

            sender = SENDERS.get(channel.channel_type)
            if not sender:
                return False, f"Unknown channel type: {channel.channel_type}"

            message = render_template(channel.message_template, context)
            message = truncate_message(message, channel.channel_type)

            success, error = await sender.send(message, channel.config)
            self._update_channel_status(channel, success, error)

            await session.commit()

            return success, error
