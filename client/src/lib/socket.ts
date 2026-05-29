import { io } from "socket.io-client";

const getSocketUrl = () => {
  try {
    const origin = window.location.origin;
    if (!origin || typeof origin !== 'string') return '';
    return import.meta.env.VITE_SOCKET_URL || origin;
  } catch (e) {
    return '';
  }
};

const socketUrl = getSocketUrl();

export const socket = io(socketUrl, {
  path: "/socket.io",
  reconnectionAttempts: 5,
  reconnectionDelay: 1000,
});

socket.on("connect", () => {
  console.log("[Socket] Connected:", socket.id);
  socket.emit("join:dashboard", "live");
});

socket.on("disconnect", () => {
  console.log("[Socket] Disconnected");
});

socket.on("connect_error", (error) => {
  console.log("[Socket] Connection error:", error.message);
});

export function joinScanRoom(scanId: string) {
  socket.emit("subscribe:scan", scanId);
  socket.emit("join:scan", scanId);
}

export function leaveScanRoom(scanId: string) {
  socket.emit("unsubscribe:scan", scanId);
}

export function authenticateSocket(userId: string) {
  socket.emit("authenticate", userId);
}
