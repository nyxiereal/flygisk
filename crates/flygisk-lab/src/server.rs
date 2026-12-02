use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::{Duration, Instant},
};

const MAX_HEADER_BYTES: usize = 8192;
const INDEX: &[u8] = include_bytes!("../../../web/index.html");
const STYLE: &[u8] = include_bytes!("../../../web/style.css");
const SCRIPT: &[u8] = include_bytes!("../../../web/app.js");

struct DeadlineStream<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}

impl<'a> DeadlineStream<'a> {
    fn new(stream: &'a mut TcpStream) -> Self {
        Self {
            stream,
            deadline: Instant::now() + Duration::from_secs(2),
        }
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    }
}

impl Read for DeadlineStream<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        let count = self.stream.read(bytes)?;
        self.remaining()?;
        Ok(count)
    }
}

impl Write for DeadlineStream<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        let count = self.stream.write(bytes)?;
        self.remaining()?;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Route {
    Index,
    Style,
    Script,
    Report,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HttpError {
    BadRequest,
    Forbidden,
    NotFound,
    MethodNotAllowed,
    Timeout,
    TooLarge,
}

impl HttpError {
    fn status(self) -> &'static str {
        match self {
            Self::BadRequest => "400 Bad Request",
            Self::Forbidden => "403 Forbidden",
            Self::NotFound => "404 Not Found",
            Self::MethodNotAllowed => "405 Method Not Allowed",
            Self::Timeout => "408 Request Timeout",
            Self::TooLarge => "431 Request Header Fields Too Large",
        }
    }
}

fn parse_request(request: &[u8], port: u16) -> Result<Route, HttpError> {
    if request.len() > MAX_HEADER_BYTES {
        return Err(HttpError::TooLarge);
    }
    let request = std::str::from_utf8(request).map_err(|_| HttpError::BadRequest)?;
    if !request.is_ascii() || !request.ends_with("\r\n\r\n") {
        return Err(HttpError::BadRequest);
    }
    let mut lines = request[..request.len() - 4].split("\r\n");
    let mut parts = lines.next().ok_or(HttpError::BadRequest)?.split(' ');
    let method = parts.next().ok_or(HttpError::BadRequest)?;
    let path = parts.next().ok_or(HttpError::BadRequest)?;
    if parts.next() != Some("HTTP/1.1") || parts.next().is_some() {
        return Err(HttpError::BadRequest);
    }
    let mut host = None;
    let mut origin = None;
    let mut content_length = None;
    let mut fetch_site = None;
    for line in lines {
        let (key, value) = line.split_once(':').ok_or(HttpError::BadRequest)?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(HttpError::BadRequest);
        }
        if value
            .bytes()
            .any(|byte| byte.is_ascii_control() && byte != b'\t')
        {
            return Err(HttpError::BadRequest);
        }
        let value = value.trim();
        let slot = if key.eq_ignore_ascii_case("host") {
            &mut host
        } else if key.eq_ignore_ascii_case("origin") {
            &mut origin
        } else if key.eq_ignore_ascii_case("content-length") {
            &mut content_length
        } else if key.eq_ignore_ascii_case("sec-fetch-site") {
            &mut fetch_site
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            return Err(HttpError::BadRequest);
        } else {
            continue;
        };
        if slot.replace(value).is_some() {
            return Err(HttpError::BadRequest);
        }
    }
    let host = host.ok_or(HttpError::BadRequest)?;
    if host != format!("127.0.0.1:{port}") && host != format!("localhost:{port}") {
        return Err(HttpError::Forbidden);
    }
    if origin.is_some_and(|origin| origin != format!("http://{host}"))
        || fetch_site.is_some_and(|site| !matches!(site, "same-origin" | "none"))
    {
        return Err(HttpError::Forbidden);
    }
    if method != "GET" {
        return Err(HttpError::MethodNotAllowed);
    }
    if content_length.is_some_and(|length| length != "0") {
        return Err(HttpError::BadRequest);
    }
    match path {
        "/" => Ok(Route::Index),
        "/style.css" => Ok(Route::Style),
        "/app.js" => Ok(Route::Script),
        "/api/report" => Ok(Route::Report),
        _ => Err(HttpError::NotFound),
    }
}

fn read_request(stream: &mut impl Read) -> Result<Vec<u8>, HttpError> {
    let mut request = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        let count = match stream.read(&mut chunk) {
            Ok(0) => return Err(HttpError::BadRequest),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(HttpError::Timeout);
            }
            Err(_) => return Err(HttpError::BadRequest),
        };
        if request.len() + count > MAX_HEADER_BYTES {
            return Err(HttpError::TooLarge);
        }
        request.extend_from_slice(&chunk[..count]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            return Ok(request);
        }
        if request.len() == MAX_HEADER_BYTES {
            return Err(HttpError::TooLarge);
        }
    }
}

fn respond(
    stream: &mut impl Write,
    status: &str,
    content_type: &str,
    body: &[u8],
    head: bool,
) -> io::Result<()> {
    let allow = if status == HttpError::MethodNotAllowed.status() {
        "Allow: GET\r\n"
    } else {
        ""
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
        Connection: close\r\n{allow}Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
        X-Frame-Options: DENY\r\nCross-Origin-Resource-Policy: same-origin\r\n\
        Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; \
        object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n\r\n",
        body.len()
    )?;
    if !head {
        stream.write_all(body)?;
    }
    Ok(())
}

fn handle(stream: &mut TcpStream, port: u16, report: &[u8]) -> io::Result<()> {
    let request = read_request(&mut DeadlineStream::new(stream));
    let head = request
        .as_ref()
        .is_ok_and(|request| request.starts_with(b"HEAD "));
    let stream = &mut DeadlineStream::new(stream);
    match request.and_then(|request| parse_request(&request, port)) {
        Ok(route) => {
            let (content_type, body) = match route {
                Route::Index => ("text/html; charset=utf-8", INDEX),
                Route::Style => ("text/css; charset=utf-8", STYLE),
                Route::Script => ("text/javascript; charset=utf-8", SCRIPT),
                Route::Report => ("application/json; charset=utf-8", report),
            };
            respond(stream, "200 OK", content_type, body, head)
        }
        Err(error) => respond(
            stream,
            error.status(),
            "text/plain; charset=utf-8",
            error.status().as_bytes(),
            head,
        ),
    }
}

pub fn serve(port: u16, report: &[u8]) -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    eprintln!("flygisk-lab: immutable report at http://127.0.0.1:{port}");
    for connection in listener.incoming() {
        match connection {
            Ok(mut stream) => {
                if let Err(error) = handle(&mut stream, port, report) {
                    eprintln!("flygisk-lab: connection failed: {error}");
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, path: &str, headers: &str) -> Vec<u8> {
        format!("{method} {path} HTTP/1.1\r\n{headers}\r\n").into_bytes()
    }

    #[test]
    fn exposes_only_the_fixed_get_routes() {
        for (path, route) in [
            ("/", Route::Index),
            ("/style.css", Route::Style),
            ("/app.js", Route::Script),
            ("/api/report", Route::Report),
        ] {
            assert_eq!(
                parse_request(&request("GET", path, "Host: 127.0.0.1:8787\r\n"), 8787),
                Ok(route)
            );
        }
        for path in [
            "/api/run",
            "/api/load",
            "/../Cargo.toml",
            "/%2e%2e/Cargo.toml",
            "/api/report?run=1",
        ] {
            assert_eq!(
                parse_request(&request("GET", path, "Host: localhost:8787\r\n"), 8787),
                Err(HttpError::NotFound)
            );
        }
        for method in ["POST", "PUT", "DELETE", "HEAD", "OPTIONS"] {
            assert_eq!(
                parse_request(
                    &request(method, "/api/report", "Host: localhost:8787\r\n"),
                    8787
                ),
                Err(HttpError::MethodNotAllowed)
            );
        }
    }

    #[test]
    fn rejects_rebinding_and_cross_origin_requests() {
        for headers in [
            "Host: attacker.invalid:8787\r\n",
            "Host: localhost:9000\r\n",
            "Host: localhost:8787\r\nOrigin: https://attacker.invalid\r\n",
            "Host: localhost:8787\r\nOrigin: null\r\n",
            "Host: localhost:8787\r\nOrigin: http://localhost:9000\r\n",
            "Host: localhost:8787\r\nSec-Fetch-Site: cross-site\r\n",
            "Host: localhost:8787\r\nSec-Fetch-Site: same-site\r\n",
        ] {
            assert_eq!(
                parse_request(&request("GET", "/api/report", headers), 8787),
                Err(HttpError::Forbidden)
            );
        }
        assert_eq!(
            parse_request(
                &request(
                    "GET",
                    "/api/report",
                    "Host: localhost:8787\r\nOrigin: http://localhost:8787\r\nSec-Fetch-Site: same-origin\r\n"
                ),
                8787
            ),
            Ok(Route::Report)
        );
    }

    #[test]
    fn rejects_ambiguous_malformed_and_oversized_requests() {
        for headers in [
            "",
            "Host: localhost:8787\r\nHost: localhost:8787\r\n",
            "Host: localhost:8787\r\nOrigin: a\r\nOrigin: b\r\n",
            "Host: localhost:8787\r\nTransfer-Encoding: chunked\r\n",
            "Host: localhost:8787\r\nContent-Length: 1\r\n",
            "Host: localhost:8787\r\nContent-Length: 0\r\nContent-Length: 0\r\n",
            "Host : localhost:8787\r\n",
            "Host: localhost:8787\r\nBad header\r\n",
        ] {
            assert_eq!(
                parse_request(&request("GET", "/", headers), 8787),
                Err(HttpError::BadRequest)
            );
        }
        assert_eq!(parse_request(b"\xff", 8787), Err(HttpError::BadRequest));
        assert_eq!(
            parse_request(b"GET / HTTP/1.1\nHost: localhost:8787\n\n", 8787),
            Err(HttpError::BadRequest)
        );
        assert_eq!(
            parse_request(&vec![b'a'; MAX_HEADER_BYTES + 1], 8787),
            Err(HttpError::TooLarge)
        );
        let mut pipelined = request("GET", "/", "Host: localhost:8787\r\n");
        pipelined.extend_from_slice(b"GET /api/run HTTP/1.1\r\n\r\n");
        assert_eq!(parse_request(&pipelined, 8787), Err(HttpError::BadRequest));
    }

    #[test]
    fn bounds_header_reads() {
        assert_eq!(
            read_request(&mut &vec![b'a'; MAX_HEADER_BYTES][..]),
            Err(HttpError::TooLarge)
        );
        assert_eq!(
            read_request(&mut &b"GET / HTTP/1.1\r\n"[..]),
            Err(HttpError::BadRequest)
        );
        let valid = request("GET", "/", "Host: localhost:8787\r\n");
        assert_eq!(read_request(&mut &valid[..]), Ok(valid));
    }

    #[test]
    fn expired_deadlines_prevent_reads_and_writes() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut connection = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut stream = DeadlineStream {
            stream: &mut connection,
            deadline: Instant::now() - Duration::from_secs(1),
        };
        assert_eq!(
            stream.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            stream.write(b"test").unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn head_errors_have_headers_without_a_body() {
        let mut response = Vec::new();
        respond(
            &mut response,
            "405 Method Not Allowed",
            "text/plain",
            b"error",
            true,
        )
        .unwrap();
        let response = String::from_utf8(response).unwrap();
        assert!(response.contains("Content-Length: 5\r\n"));
        assert!(response.ends_with("\r\n\r\n"));
    }

    #[test]
    fn sends_security_headers_and_an_exact_length() {
        let mut response = Vec::new();
        respond(&mut response, "200 OK", "application/json", b"{}", false).unwrap();
        let response = String::from_utf8(response).unwrap();
        assert!(response.contains("Content-Length: 2\r\n"));
        assert!(response.contains("Content-Security-Policy:"));
        assert!(response.contains("Cross-Origin-Resource-Policy: same-origin\r\n"));
        assert!(!response.contains("Access-Control-Allow-Origin"));
        assert!(response.ends_with("\r\n\r\n{}"));
        let mut response = Vec::new();
        respond(
            &mut response,
            HttpError::MethodNotAllowed.status(),
            "text/plain",
            b"",
            false,
        )
        .unwrap();
        assert!(
            String::from_utf8(response)
                .unwrap()
                .contains("Allow: GET\r\n")
        );
    }
}
