use std::io;
use std::time::Duration;
use tokio::net::{TcpStream, lookup_host};
use tokio::task::JoinSet;

/// Longer than the round trip to any healthy partner, so that such a partner sees one connection only.
const NEXT_ADDRESS_AFTER: Duration = Duration::from_secs(1);

/// Connects like `TcpStream::connect`, but an address that does not answer no longer holds up the next one.
/// The first connection wins, the others are dropped before anything is sent on them.
pub async fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    first_to_answer(lookup_host((host, port)).await?).await
}

async fn first_to_answer(mut addrs: impl Iterator<Item = std::net::SocketAddr>) -> io::Result<TcpStream> {
    let mut tries = JoinSet::new();
    let mut last_err = io::Error::new(io::ErrorKind::InvalidInput, "could not resolve to any address");
    loop {
        let next = addrs.next();
        let more = next.is_some();
        if let Some(addr) = next {
            tries.spawn(TcpStream::connect(addr));
        }
        let wait = if more { NEXT_ADDRESS_AFTER } else { Duration::MAX };
        match tokio::time::timeout(wait, tries.join_next()).await {
            Ok(Some(Ok(Ok(stream)))) => return Ok(stream),
            Ok(Some(Ok(Err(e)))) => last_err = e,
            Ok(Some(Err(e))) => last_err = e.into(),
            Ok(None) => return Err(last_err),
            Err(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::time::Instant;
    use tokio::net::{TcpListener, TcpSocket};

    /// An address that never answers: a listener whose queue is full drops every further connection.
    async fn silent() -> (SocketAddr, impl Sized) {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut queued = Vec::new();
        while let Ok(stream) = tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(addr)).await {
            queued.push(stream.unwrap());
        }
        (addr, (listener, queued))
    }

    async fn healthy() -> (SocketAddr, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        (listener.local_addr().unwrap(), listener)
    }

    async fn refusing() -> SocketAddr {
        healthy().await.0
    }

    #[tokio::test]
    async fn silent_and_refusing_addresses_do_not_hold_up_the_one_that_answers() {
        let ((dead, _queue), refusing, (good, _listener)) = (silent().await, refusing().await, healthy().await);
        let started = Instant::now();
        let stream = first_to_answer([refusing, dead, refusing, good].into_iter()).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), good);
        assert!(started.elapsed() >= NEXT_ADDRESS_AFTER && started.elapsed() < NEXT_ADDRESS_AFTER * 3);
    }

    #[tokio::test]
    async fn a_healthy_partner_sees_one_connection() {
        let ((first, first_listener), (second, second_listener)) = (healthy().await, healthy().await);
        let stream = first_to_answer([first, second].into_iter()).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), first);
        first_listener.accept().await.unwrap();
        let one_more = async { tokio::select! { _ = first_listener.accept() => {}, _ = second_listener.accept() => {} } };
        assert!(tokio::time::timeout(NEXT_ADDRESS_AFTER * 3 / 2, one_more).await.is_err());
    }

    #[tokio::test]
    async fn no_usable_address_is_an_error() {
        let refused = first_to_answer([refusing().await, refusing().await].into_iter()).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
        let nothing = first_to_answer(std::iter::empty()).await.unwrap_err();
        assert_eq!(nothing.kind(), io::ErrorKind::InvalidInput);
    }
}
