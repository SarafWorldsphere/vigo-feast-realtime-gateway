import asyncio
import os
import time
from typing import Any, Dict, Optional
import socketio
from fastapi import FastAPI, Header, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from jose import JWTError, jwt
from pydantic import BaseModel

# ---------------------------------------------------------------------------
# Configuration & Security
# ---------------------------------------------------------------------------
# Secret key shared between backends and gateway so outsiders cannot fake events
INTERNAL_SECRET = os.environ["REALTIME_GATEWAY_SECRET"]
REALTIME_TOKEN_SECRET = os.environ["REALTIME_TOKEN_SECRET"]
TOKEN_ALGORITHM = "HS256"
TOKEN_AUDIENCE = "vigofeast-realtime"
PORT = int(os.getenv("PORT", "21109"))

# Allowed origins for all frontends (dev & EC2 production)
ALLOWED_ORIGINS = [
    # Local development
    "http://localhost:20004",
    "http://127.0.0.1:20004",
    "http://localhost:21104",
    "http://127.0.0.1:20005",
    "http://127.0.0.1:8000",
    "http://localhost:3000",
    "http://localhost:3001",
    "http://127.0.0.1:3001",
    # Production
    "https://restaurant.vigofeast.swais.in",
    "https://customer.vigofeast.swais.in",
    "https://delivery.vigofeast.swais.in",
]

# ---------------------------------------------------------------------------
# Socket.IO Async Server Setup
# ---------------------------------------------------------------------------
# Restrict Socket.IO connections to configured frontend origins
sio = socketio.AsyncServer(
    async_mode="asgi",
    cors_allowed_origins=ALLOWED_ORIGINS,
    ping_timeout=60,
    ping_interval=25,
)

# ---------------------------------------------------------------------------
# FastAPI Application Setup
# ---------------------------------------------------------------------------
fastapi_app = FastAPI(title="VigoFeast Realtime Gateway", version="1.0.0")

fastapi_app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Pydantic Schema for Internal Publishing
# ---------------------------------------------------------------------------
class PublishEventRequest(BaseModel):
    target_type: str  # "restaurant", "customer", "order", "rider", or "broadcast"
    target_id: Optional[str] = None  # e.g., restaurant UUID or customer ID
    event: str  # e.g., "order_placed", "order_status_updated"
    data: Dict[str, Any]  # The event payload


# ---------------------------------------------------------------------------
# Socket.IO Event Handlers
# ---------------------------------------------------------------------------
async def disconnect_expired_client(sid, expires_at):
    delay = max(0, expires_at - time.time())
    await asyncio.sleep(delay)

    if sio.manager.is_connected(sid, "/"):
        print(f"Realtime token expired: sid={sid}")
        await sio.disconnect(sid)


@sio.event
async def connect(sid, environ, auth):
    if not isinstance(auth, dict):
        return False

    token = auth.get("token")

    if not isinstance(token, str) or not token:
        return False

    try:
        payload = jwt.decode(
            token,
            REALTIME_TOKEN_SECRET,
            algorithms=[TOKEN_ALGORITHM],
            audience=TOKEN_AUDIENCE,
            issuer="vigofeast-restaurant",
            options={
                "require_exp": True,
                "require_sub": True,
                "require_aud": True,
                "require_iss": True,
            },
        )

        if payload.get("type") != "realtime":
            return False

        if payload.get("role") != "restaurant":
            return False

        restaurant_id = payload.get("restaurant_id")

        if not restaurant_id:
            return False

        allowed_rooms = [
            f"restaurant:{restaurant_id}"
        ]

        await sio.save_session(sid, {
            "user_id": payload["sub"],
            "role": payload["role"],
            "allowed_rooms": allowed_rooms,
            "expires_at": payload["exp"],
        })

        sio.start_background_task(
            disconnect_expired_client,
            sid,
            payload["exp"],
        )

        print(f"Authenticated client connected: sid={sid}")

    except (JWTError, ValueError, TypeError, KeyError):
        print("Realtime authentication rejected")
        return False


@sio.event
async def disconnect(sid):
    """
    Called when a client disconnects.
    """
    print(f"Client disconnected: sid={sid}")


@sio.event
async def join_room(sid, data):
    if not isinstance(data, dict):
        return {
            "status": "error",
            "message": "Invalid request",
        }

    room = data.get("room")

    if not isinstance(room, str) or not room:
        return {
            "status": "error",
            "message": "Missing or invalid room name",
        }

    try:
        session = await sio.get_session(sid)
    except KeyError:
        await sio.disconnect(sid)
        return {"status": "error", "message": "Unauthorized"}

    # Check token expiry
    if time.time() >= session.get("expires_at", 0):
        await sio.disconnect(sid)
        return {"status": "error", "message": "Token expired"}

    # Check room authorization
    allowed_rooms = session.get("allowed_rooms", [])

    if room not in allowed_rooms:
        print(f"Unauthorized room access denied: sid={sid}")

        return {
            "status": "error",
            "message": "Unauthorized room access",
        }

    await sio.enter_room(sid, room)

    print(f"Client {sid} joined authorized room: {room}")

    return {
        "status": "ok",
        "joined": room,
    }


@sio.event
async def leave_room(sid, data):
    """
    Client unsubscribes from a room.
    """
    room = data.get("room")
    if room:
        await sio.leave_room(sid, room)
        print(f"Client {sid} left room: {room}")
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Internal REST API Endpoints (Used by Backends)
# ---------------------------------------------------------------------------
@fastapi_app.get("/health")
async def health_check():
    """Service health check endpoint."""
    return {
        "status": "healthy",
        "service": "realtime-gateway",
        "port": PORT,
    }


@fastapi_app.post("/publish")
async def publish_event(
    req: PublishEventRequest,
    x_internal_secret: Optional[str] = Header(None, alias="X-Internal-Secret"),
):
    """
    Internal endpoint called by Restaurant Backend, Customer Backend, or Delivery Backend.
    """
    # 1. Verify internal secret
    if x_internal_secret != INTERNAL_SECRET:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing X-Internal-Secret",
        )

    # 2. Determine target room
    if req.target_type == "broadcast":
        # Broadcast to everyone
        await sio.emit(req.event, req.data)
        print(f"Broadcasted event '{req.event}' to all clients")
    else:
        if not req.target_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="target_id is required when target_type is not broadcast",
            )
        room_name = f"{req.target_type}:{req.target_id}"
        # Emit only to clients inside this specific room
        await sio.emit(req.event, req.data, room=room_name)
        print(f"Emitted '{req.event}' to room: {room_name}")

    return {"status": "success", "event": req.event}


# ---------------------------------------------------------------------------
# Mount Socket.IO into FastAPI ASGI Application
# ---------------------------------------------------------------------------
app = socketio.ASGIApp(sio, other_asgi_app=fastapi_app, socketio_path="/socket.io")