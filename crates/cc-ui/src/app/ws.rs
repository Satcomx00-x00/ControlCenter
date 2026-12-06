//! WebSocket to the server, as an async stream of text messages.

use futures::{StreamExt, channel::mpsc};
use serde::Serialize;
use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::{CloseEvent, MessageEvent, WebSocket};

pub enum Event {
    Open,
    Text(String),
    Closed(String),
}

/// Cheap handle for sending (clone it into event handlers).
#[derive(Clone)]
pub struct Sender(WebSocket);

impl Sender {
    pub fn send<T: Serialize>(&self, msg: &T) {
        if self.0.ready_state() == WebSocket::OPEN {
            let _ = self
                .0
                .send_with_str(&serde_json::to_string(msg).expect("serializable"));
        }
    }

    pub fn close(&self) {
        let _ = self.0.close();
    }
}

pub struct Socket {
    ws: WebSocket,
    rx: mpsc::UnboundedReceiver<Event>,
    _on_open: Closure<dyn FnMut()>,
    _on_message: Closure<dyn FnMut(MessageEvent)>,
    _on_close: Closure<dyn FnMut(CloseEvent)>,
}

impl Socket {
    /// Connects to `path` on the server and waits until the socket is open.
    pub async fn open(path: &str) -> Result<Socket, String> {
        let loc = web_sys::window().expect("window").location();
        let scheme = if loc.protocol().unwrap_or_default() == "https:" {
            "wss:"
        } else {
            "ws:"
        };
        let url = format!("{scheme}//{}{path}", loc.host().unwrap_or_default());
        let ws = WebSocket::new(&url).map_err(|_| "cannot open a connection".to_string())?;
        let (tx, rx) = mpsc::unbounded();

        let t = tx.clone();
        let on_open = Closure::<dyn FnMut()>::new(move || {
            let _ = t.unbounded_send(Event::Open);
        });
        let t = tx.clone();
        let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |e: MessageEvent| {
            if let Some(s) = e.data().as_string() {
                let _ = t.unbounded_send(Event::Text(s));
            }
        });
        let t = tx;
        let on_close = Closure::<dyn FnMut(CloseEvent)>::new(move |e: CloseEvent| {
            let reason = e.reason();
            let _ = t.unbounded_send(Event::Closed(if reason.is_empty() {
                "connection closed".into()
            } else {
                reason
            }));
            t.close_channel();
        });
        ws.set_onopen(Some(on_open.as_ref().unchecked_ref()));
        ws.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
        ws.set_onclose(Some(on_close.as_ref().unchecked_ref()));

        let mut s = Socket {
            ws,
            rx,
            _on_open: on_open,
            _on_message: on_message,
            _on_close: on_close,
        };
        match s.rx.next().await {
            Some(Event::Open) => Ok(s),
            Some(Event::Closed(r)) => Err(r),
            _ => Err("connection failed".into()),
        }
    }

    pub fn sender(&self) -> Sender {
        Sender(self.ws.clone())
    }

    pub fn send<T: Serialize>(&self, msg: &T) {
        self.sender().send(msg)
    }

    /// Next text message, or `Err(reason)` once the socket is closed.
    pub async fn recv(&mut self) -> Result<String, String> {
        loop {
            match self.rx.next().await {
                Some(Event::Text(s)) => return Ok(s),
                Some(Event::Open) => continue,
                Some(Event::Closed(r)) => return Err(r),
                None => return Err("connection closed".into()),
            }
        }
    }

    /// Next message decoded as `T`.
    pub async fn recv_json<T: serde::de::DeserializeOwned>(&mut self) -> Result<T, String> {
        let s = self.recv().await?;
        serde_json::from_str(&s).map_err(|e| format!("unexpected message: {e}"))
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.ws.set_onopen(None);
        self.ws.set_onmessage(None);
        self.ws.set_onclose(None);
        let _ = self.ws.close();
    }
}
