"""RabbitMQ messaging helpers and routing-key constants."""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Optional

import aio_pika
from aio_pika import ExchangeType, Message
from aio_pika.abc import AbstractChannel, AbstractRobustConnection

from sentinel_common.config import get_settings
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

# Exchange
EXCHANGE_EVENTS = "sentinel.events"

# Routing keys
RK_SCAN_REQUESTED = "scan.requested"
RK_SCAN_COMPLETED = "scan.completed"
RK_FINDING_CREATED = "finding.created"
RK_NOTIFICATION_SEND = "notification.send"
RK_SCHEDULE_TRIGGER = "schedule.trigger"

ALL_ROUTING_KEYS = (
    RK_SCAN_REQUESTED,
    RK_SCAN_COMPLETED,
    RK_FINDING_CREATED,
    RK_NOTIFICATION_SEND,
    RK_SCHEDULE_TRIGGER,
)

MessageHandler = Callable[[bytes, dict[str, Any]], Awaitable[None]]


class MessageBus:
    """Lightweight RabbitMQ publisher / consumer stub using aio-pika."""

    def __init__(self, url: Optional[str] = None, exchange_name: str = EXCHANGE_EVENTS):
        self._url = url or get_settings().rabbitmq_url
        self._exchange_name = exchange_name
        self._connection: Optional[AbstractRobustConnection] = None
        self._channel: Optional[AbstractChannel] = None

    @property
    def connected(self) -> bool:
        return self._connection is not None and not self._connection.is_closed

    async def connect(self) -> None:
        """Open a robust connection and declare the events exchange."""
        if self.connected:
            return
        self._connection = await aio_pika.connect_robust(self._url)
        self._channel = await self._connection.channel()
        await self._channel.declare_exchange(
            self._exchange_name,
            ExchangeType.TOPIC,
            durable=True,
        )
        logger.info("rabbitmq_connected", exchange=self._exchange_name)

    async def disconnect(self) -> None:
        """Close channel and connection."""
        if self._channel is not None and not self._channel.is_closed:
            await self._channel.close()
        if self._connection is not None and not self._connection.is_closed:
            await self._connection.close()
        self._channel = None
        self._connection = None
        logger.info("rabbitmq_disconnected")

    async def publish(
        self,
        routing_key: str,
        body: bytes,
        *,
        content_type: str = "application/json",
        headers: Optional[dict[str, Any]] = None,
    ) -> None:
        """Publish a message to the events exchange."""
        if self._channel is None:
            await self.connect()
        assert self._channel is not None
        exchange = await self._channel.get_exchange(self._exchange_name)
        message = Message(
            body=body,
            content_type=content_type,
            headers=headers or {},
            delivery_mode=aio_pika.DeliveryMode.PERSISTENT,
        )
        await exchange.publish(message, routing_key=routing_key)
        logger.debug("message_published", routing_key=routing_key, size=len(body))

    async def subscribe(
        self,
        queue_name: str,
        routing_keys: list[str],
        handler: MessageHandler,
        *,
        prefetch: int = 10,
    ) -> None:
        """Bind a durable queue and consume matching routing keys."""
        if self._channel is None:
            await self.connect()
        assert self._channel is not None
        await self._channel.set_qos(prefetch_count=prefetch)
        exchange = await self._channel.get_exchange(self._exchange_name)
        queue = await self._channel.declare_queue(queue_name, durable=True)
        for key in routing_keys:
            await queue.bind(exchange, routing_key=key)

        async with queue.iterator() as queue_iter:
            async for message in queue_iter:
                async with message.process():
                    headers = dict(message.headers or {})
                    await handler(message.body, headers)


async def check_rabbitmq(url: Optional[str] = None) -> bool:
    """Return True if a short-lived connection succeeds."""
    rabbit_url = url or get_settings().rabbitmq_url
    try:
        connection = await aio_pika.connect_robust(rabbit_url)
        await connection.close()
        return True
    except Exception:
        return False
