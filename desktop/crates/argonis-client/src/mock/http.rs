//! Le strict nécessaire de HTTP/1.1 au-dessus de TLS : une requête à la fois, en JSON.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use super::MockServer;

/// Corps refusé au-delà de cette taille : la connexion est fermée.
const MAX_BODY: usize = 1 << 20;

/// Une requête lue sur la connexion.
pub(super) struct Request {
    pub(super) method: String,
    pub(super) target: String,
    pub(super) bearer: Option<String>,
    pub(super) body: Vec<u8>,
    /// Le client a demandé `Connection: close`
    pub(super) close: bool,
}

impl MockServer {
    pub(super) fn serve_conn(&self, tcp: TcpStream, cfg: Arc<rustls::ServerConfig>) -> std::io::Result<()> {
        tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
        let conn = rustls::ServerConnection::new(cfg).map_err(std::io::Error::other)?;
        let mut r = BufReader::new(rustls::StreamOwned::new(conn, tcp));
        while let Some(req) = read_request(&mut r)? {
            let (status, resp) = self.handle(&req.method, &req.target, req.bearer.as_deref(), &req.body);
            write_response(r.get_mut(), status, &serde_json::to_vec(&resp).unwrap_or_default())?;
            if req.close {
                break;
            }
        }
        Ok(())
    }
}

/// La requête suivante, ou rien quand le client a fermé (ou envoie un corps trop gros).
fn read_request(r: &mut impl BufRead) -> std::io::Result<Option<Request>> {
    let mut line = String::new();
    if r.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let (method, target) = (parts.next().unwrap_or("").to_owned(), parts.next().unwrap_or("/").to_owned());
    let headers = read_headers(r)?;
    let len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    if len > MAX_BODY {
        return Ok(None);
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body)?;
    Ok(Some(Request {
        method,
        target,
        bearer: headers.get("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(str::to_owned),
        body,
        close: headers.get("connection").is_some_and(|v| v.eq_ignore_ascii_case("close")),
    }))
}

/// Les en-têtes jusqu'à la ligne vide, noms en minuscules.
fn read_headers(r: &mut impl BufRead) -> std::io::Result<HashMap<String, String>> {
    let mut headers = HashMap::new();
    loop {
        let mut h = String::new();
        r.read_line(&mut h)?;
        let h = h.trim_end();
        if h.is_empty() {
            return Ok(headers);
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
}

fn write_response(w: &mut impl Write, status: u16, body: &[u8]) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    write!(
        w,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )?;
    w.write_all(body)?;
    w.flush()
}
