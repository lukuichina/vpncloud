// VpnCloud - Peer-to-Peer VPN (Windows single-thread fast path)
// Event-driven wait using WSAEventSelect + WaitForMultipleObjects on
// [socket_read_event, wintun_read_event] to avoid select/poll quantization
// and cross-handle polling overhead.

use std::{io, os::windows::io::RawSocket};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Networking::WinSock::{
    WSAEventSelect, WSACreateEvent, WSACloseEvent, WSAEnumNetworkEvents, WSANETWORKEVENTS,
    FD_READ, FD_CLOSE, FD_READ_BIT, FD_CLOSE_BIT, SOCKET_ERROR, WSAEVENT, SOCKET,
};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects};

use super::WaitResult;

pub struct WindowsWait {
    socket: SOCKET,
    socket_event: WSAEVENT,
    device_event: HANDLE,
    /// Optional cross-thread wakeup handle (created by the control plane). When set,
    /// it is waited on first so a handshaked WS connection can be mounted without
    /// waiting for `poll_timeout_ms`.
    wakeup_event: Option<HANDLE>,
    timeout_ms: u32,
    closed: bool,
}

impl WindowsWait {
    pub fn new(socket: RawSocket, device_event: RawSocket, timeout_ms: u32) -> io::Result<Self> {
        unsafe {
            let sock = socket as SOCKET;
            let ev: WSAEVENT = WSACreateEvent();
            if ev == 0 {
                return Err(io::Error::last_os_error());
            }
            let result = WSAEventSelect(sock, ev, (FD_READ | FD_CLOSE) as i32);
            info!("WindowsWait::new: socket={:?}, WSAEventSelect result={}", sock, result);
            if result == SOCKET_ERROR {
                let e = io::Error::last_os_error();
                WSACloseEvent(ev);
                return Err(e);
            }
            Ok(Self {
                socket: sock,
                socket_event: ev,
                device_event: device_event as HANDLE,
                wakeup_event: None,
                timeout_ms,
                closed: false,
            })
        }
    }

    /// Like `new`, but also registers an externally-owned wakeup handle that is
    /// waited on first. The caller owns the handle and must keep it alive.
    pub fn with_wakeup(
        socket: RawSocket,
        device_event: RawSocket,
        wakeup_event: HANDLE,
        timeout_ms: u32,
    ) -> io::Result<Self> {
        let mut s = Self::new(socket, device_event, timeout_ms)?;
        s.wakeup_event = Some(wakeup_event);
        Ok(s)
    }

    /// Signal the wakeup handle so `next()` returns promptly (reported as a
    /// `Timeout` so the caller immediately re-enters the wait).
    pub fn trigger_wakeup(&self) {
        if let Some(w) = self.wakeup_event {
            unsafe { let _ = SetEvent(w); }
        }
    }

    pub fn testing(socket: RawSocket, device_event: RawSocket, timeout_ms: u32) -> io::Result<Self> {
        Self::new(socket, device_event, timeout_ms)
    }
}

impl Drop for WindowsWait {
    fn drop(&mut self) {
        unsafe {
            let _ = WSAEventSelect(self.socket, 0 as WSAEVENT, 0);
            WSACloseEvent(self.socket_event);
            if let Some(w) = self.wakeup_event {
                let _ = CloseHandle(w);
            }
        }
    }
}

impl Iterator for WindowsWait {
    type Item = WaitResult;

    fn next(&mut self) -> Option<Self::Item> {
        if self.closed {
            return Some(WaitResult::Error(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "socket closed",
            )));
        }
        // Layout: [wakeup, socket, device] when a wakeup handle is registered,
        // otherwise [socket, device].
        let (socket_idx, device_idx) = if self.wakeup_event.is_some() {
            (WAIT_OBJECT_0 + 1, WAIT_OBJECT_0 + 2)
        } else {
            (WAIT_OBJECT_0, WAIT_OBJECT_0 + 1)
        };
        let r = match self.wakeup_event {
            Some(w) => {
                let handles = [w as HANDLE, self.socket_event as HANDLE, self.device_event];
                let r = unsafe { WaitForMultipleObjects(3, handles.as_ptr(), 0, self.timeout_ms) };
                if r == WAIT_OBJECT_0 {
                    // Control-plane wakeup: drain it and report a timeout so the
                    // caller immediately re-enters the wait (no poll quantization).
                    let _ = unsafe { ResetEvent(w) };
                    return Some(WaitResult::Timeout);
                }
                r
            }
            None => {
                let handles = [self.socket_event as HANDLE, self.device_event];
                unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, self.timeout_ms) }
            }
        };
        if r == socket_idx {
            let mut treat_as_readable = false;
            unsafe {
                let mut events: WSANETWORKEVENTS = std::mem::zeroed();
                let rc = WSAEnumNetworkEvents(self.socket, self.socket_event, &mut events);
                if rc == SOCKET_ERROR {
                    return Some(WaitResult::Error(io::Error::last_os_error()));
                }
                let net = events.lNetworkEvents as i32;

                // FD_READ: report socket readiness; caller must drain to WOULDBLOCK.
                if (net & FD_READ as i32) != 0 {
                    if events.iErrorCode[FD_READ_BIT as usize] == 0 {
                        treat_as_readable = true;
                    } else {
                        return Some(WaitResult::Error(io::Error::from_raw_os_error(
                            events.iErrorCode[FD_READ_BIT as usize],
                        )));
                    }
                }

                // FD_CLOSE: mark closed but still allow one drain pass if FD_READ also fired.
                if (net & FD_CLOSE as i32) != 0 {
                    let close_err = events.iErrorCode[FD_CLOSE_BIT as usize];
                    if close_err != 0 && close_err != 10053 /* WSAECONNABORTED */ && close_err != 10054 /* WSAECONNRESET */ {
                        // Surface unexpected close errors, but only if no readable data remains.
                        if !treat_as_readable {
                            return Some(WaitResult::Error(io::Error::from_raw_os_error(close_err)));
                        }
                    }
                    self.closed = true;
                    // Even on graceful close there may be buffered data; ensure caller drains.
                    treat_as_readable = true;
                }
            }
            if treat_as_readable || self.closed {
                Some(WaitResult::Socket)
            } else {
                // Spurious wake without actionable FD_READ/FD_CLOSE; continue waiting.
                self.next()
            }
        } else if r == device_idx {
            Some(WaitResult::Device)
        } else if r == WAIT_TIMEOUT {
            Some(WaitResult::Timeout)
        } else if r == WAIT_FAILED {
            Some(WaitResult::Error(io::Error::last_os_error()))
        } else {
            Some(WaitResult::Error(io::Error::new(
                io::ErrorKind::Other,
                format!("WaitForMultipleObjects returned {}", r),
            )))
        }
    }
}
