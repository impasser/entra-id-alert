from typing import List
import httpx


async def send_telegram_messages(
    bot_token: str, chat_ids: List[str], text: str
) -> List[str]:
    """Send a Telegram message to multiple chat/group IDs. Returns list of errors if any."""
    if not bot_token or not chat_ids:
        return []
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    errors: List[str] = []
    # Telegram message limit is 4096 chars
    chunks = [text[i : i + 3900] for i in range(0, len(text), 3900)] or [text]
    async with httpx.AsyncClient(timeout=15.0) as client:
        for chat_id in chat_ids:
            for chunk in chunks:
                resp = await client.post(
                    url,
                    json={
                        "chat_id": chat_id,
                        "text": chunk,
                        "parse_mode": "HTML",
                        "disable_web_page_preview": True,
                    },
                )
                if resp.status_code != 200:
                    errors.append(
                        f"chat_id={chat_id}: {resp.status_code} {resp.text[:200]}"
                    )
                    break
    return errors
