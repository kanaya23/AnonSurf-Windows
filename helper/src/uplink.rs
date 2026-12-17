use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterface;
use windows_sys::Win32::Networking::WinSock::{IPPROTO_IP, IP_UNICAST_IF, SOCKET};

#[derive(Clone)]
pub struct UplinkCredentials {
    pub username: String,
    pub password: String,
}

pub fn detect_physical_if_index(exclude_if_index: Option<u32>) -> u32 {
    // Query Windows routing table for best interface toward 1.1.1.1
    let dst_ip = u32::from_ne_bytes([1, 1, 1, 1]);
    let mut best_if: u32 = 0;
    let status = unsafe { GetBestInterface(dst_ip, &mut best_if) };
    if status == NO_ERROR && best_if != 0 && Some(best_if) != exclude_if_index {
        return best_if;
    }
    0
}

pub fn bind_socket_to_if(stream: &TcpSocket, if_index: u32) -> std::io::Result<()> {
    if if_index == 0 {
        return Ok(());
    }
    use std::os::windows::io::AsRawSocket;
    let raw = stream.as_raw_socket() as SOCKET;
    // IP_UNICAST_IF expects interface index in network byte order (big-endian)
    let if_nbo = if_index.to_be();
    let rc = unsafe {
        windows_sys::Win32::Networking::WinSock::setsockopt(
            raw,
            IPPROTO_IP,
            IP_UNICAST_IF,
            &if_nbo as *const u32 as *const u8,
            std::mem::size_of::<u32>() as i32,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

pub async fn connect_direct_via_physical(
    dst: SocketAddr,
    phys_if_index: u32,
) -> std::io::Result<TcpStream> {
    let socket = match dst {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    if dst.is_ipv4() && phys_if_index != 0 {
        bind_socket_to_if(&socket, phys_if_index)?;
    }
    socket.connect(dst).await
}

pub struct UplinkServer {
    pub port: u16,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

impl UplinkServer {
    pub async fn start(
        bind_port: u16,
        creds: UplinkCredentials,
        phys_if: Arc<AtomicU32>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, bind_port)).await?;
        let actual_port = listener.local_addr()?.port();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let phys_ref = phys_if.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let c = creds.clone();
                                let p = phys_ref.clone();
                                tokio::spawn(async move {
                                    let _ = handle_socks5_client(stream, c, p).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            port: actual_port,
            shutdown_tx,
        })
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn handle_socks5_client(
    mut client: TcpStream,
    creds: UplinkCredentials,
    phys_if: Arc<AtomicU32>,
) -> std::io::Result<()> {
    // 1. Greeting: VER(1), NMETHODS(1), METHODS(...)
    let mut header = [0u8; 2];
    client.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Not SOCKS5"));
    }
    let mut methods = vec![0u8; header[1] as usize];
    client.read_exact(&mut methods).await?;

    let require_auth = !creds.username.is_empty();
    if require_auth {
        if !methods.contains(&0x02) {
            client.write_all(&[0x05, 0xff]).await?;
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "Auth required"));
        }
        client.write_all(&[0x05, 0x02]).await?;

        // RFC 1929 Username/Password subnegotiation
        let mut auth_ver = [0u8; 2];
        client.read_exact(&mut auth_ver).await?;
        if auth_ver[0] != 0x01 {
            client.write_all(&[0x01, 0x01]).await?;
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Bad auth version"));
        }
        let mut user = vec![0u8; auth_ver[1] as usize];
        client.read_exact(&mut user).await?;
        let plen = client.read_u8().await? as usize;
        let mut pass = vec![0u8; plen];
        client.read_exact(&mut pass).await?;

        let u_ok = user.as_slice() == creds.username.as_bytes();
        let p_ok = pass.as_slice() == creds.password.as_bytes();
        if !u_ok || !p_ok {
            client.write_all(&[0x01, 0x01]).await?;
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "Invalid credentials"));
        }
        client.write_all(&[0x01, 0x00]).await?;
    } else {
        client.write_all(&[0x05, 0x00]).await?;
    }

    // 2. Request: VER(1), CMD(1), RSV(1), ATYP(1)
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
        return Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Only CONNECT supported"));
    }

    let target_addr: SocketAddr = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            let port = client.read_u16().await?;
            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port)
        }
        0x03 => {
            let dlen = client.read_u8().await? as usize;
            let mut domain = vec![0u8; dlen];
            client.read_exact(&mut domain).await?;
            let port = client.read_u16().await?;
            let host = String::from_utf8_lossy(&domain);
            let mut resolved = tokio::net::lookup_host((host.as_ref(), port)).await?;
            resolved.next().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "Hostname resolution failed")
            })?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            let port = client.read_u16().await?;
            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port)
        }
        _ => {
            client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "Unknown ATYP"));
        }
    };

    let if_idx = phys_if.load(Ordering::Relaxed);
    let mut upstream = match connect_direct_via_physical(target_addr, if_idx).await {
        Ok(s) => s,
        Err(e) => {
            let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return Err(e);
        }
    };

    client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn enforces_auth_and_proxies_loopback_tcp() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 16];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let phys = Arc::new(AtomicU32::new(0));
        let creds = UplinkCredentials {
            username: "u1".into(),
            password: "p1".into(),
        };
        let srv = UplinkServer::start(0, creds, phys).await.unwrap();

        // Reject unauthenticated client
        let mut bad = TcpStream::connect(("127.0.0.1", srv.port)).await.unwrap();
        bad.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut bad_rep = [0u8; 2];
        bad.read_exact(&mut bad_rep).await.unwrap();
        assert_eq!(bad_rep, [0x05, 0xff]);

        // Valid authenticated CONNECT to echo server
        let mut good = TcpStream::connect(("127.0.0.1", srv.port)).await.unwrap();
        good.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m = [0u8; 2];
        good.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x02]);

        good.write_all(&[0x01, 0x02, b'u', b'1', 0x02, b'p', b'1']).await.unwrap();
        let mut a = [0u8; 2];
        good.read_exact(&mut a).await.unwrap();
        assert_eq!(a, [0x01, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo_port.to_be_bytes());
        good.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        good.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        good.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        good.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");

        srv.stop();
    }
}
