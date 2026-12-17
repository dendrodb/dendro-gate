//! MySQL client caching_sha2_password plaintext full-auth (RSA public key) test.

use std::net::TcpListener;
use std::thread;

use dendro_mywire::client::MyClientConfig;
use dendro_mywire::codec::WireIo;

const PUBLIC_PEM: &str = r#"-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAibS7wOWjMqUdZY/eguD8
T1ALW0+STiBwRoU1siTEPc5xA5Kexakevdwiip6voRurHqcTfYNNaPdt2iLAMe89
W835q05YuBXUnavUVbknqDg54KSwnIb1TA5glTaw8KhSNm/RcJhY/nIUSg4na6rV
qAR8bPRuDOVMddRZnKjPHqRu0WzdvljOrxfe6vBWSnqFBFnHGIVMuPRcl8CrT1o+
S78eq1ta84oPrt2eB3Fu0UoDoZhgujd1tcp8069cGilOjKEGii6EDNUoXjhH/M1x
E4AsvkVczD6EX7txvY1oQleRMc+WXUDEChoJICyGzGSCsWLyHLsyJoSyuI7oPqh1
uQIDAQAB
-----END PUBLIC KEY-----"#;
const PRIVATE_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCJtLvA5aMypR1l
j96C4PxPUAtbT5JOIHBGhTWyJMQ9znEDkp7FqR693CKKnq+hG6sepxN9g01o923a
IsAx7z1bzfmrTli4FdSdq9RVuSeoODngpLCchvVMDmCVNrDwqFI2b9FwmFj+chRK
DidrqtWoBHxs9G4M5Ux11FmcqM8epG7RbN2+WM6vF97q8FZKeoUEWccYhUy49FyX
wKtPWj5Lvx6rW1rzig+u3Z4HcW7RSgOhmGC6N3W1ynzTr1waKU6MoQaKLoQM1She
OEf8zXETgCy+RVzMPoRfu3G9jWhCV5Exz5ZdQMQKGgkgLIbMZIKxYvIcuzImhLK4
jug+qHW5AgMBAAECggEAQFs/jhCkW0RwfykkOC12rYh+rj97ZFjjsAmMhUOKlUoY
Zi+NVVpLHDc3y2oLMbOxHwO9Z6DIOkC8zcAE67FgDzotr2JPs0S8l62Y8DE2t/cD
EZpWUej+1fs4JzQmsGox9e//RWxl1xCwq8V+peJytPHXxsHbdtppB/5knQMFvU8z
VP635ZD5A6mLV3UEdpxTN05TOI6a5yzuUuS1i5EzUk4bKfcRqUHEQPvjscgxgS9+
uu+NElqKLi9urD4SCNpIcApPqc9zCgcNNWFzgv4tzUI2p13D9ec2Uv2uCwfjbK5f
MGEoUBkNbKkhj5M0WyW9UMyzwRI24OrESk9+BSmVgwKBgQC/hq3X+Tf134+8zKuo
G8JY330IBK7pwXv/8ZK4LBdEcFOiPBjiBe9tCy+H6ik2UIA+1jl4EeaGYQFy4Xcv
Vx87zjx+CP6yBqCEAaJjyupGot9I9sQgn/MhNIcPmJwt44zeLadWiOKThKjHWWyV
U06ajc+DBQ+v1UayVkphb4QYOwKBgQC4D/MmR/o7MbpZd2bP2Bz8labtcy5kBYrp
uqk63rOCCJNnvTGqxy+hBi44gLzUATdt7HrBEt6+lpr8d5GZ9WYx96T9fEI46PjT
DA+eCmFvbNRcR3uGDd58ck/teWYJ7wtCYxMVrloF1G+BCK1hVRggT2O8vgc5bJSr
oGijxfa+mwKBgF+TFa1w8DwCE/hjKkX5lEJFRF979s0vgHF4W38MgY/lfda3prMj
wxbnPhDVCTvRcC3rOUJxrFfikJaDbLZzA2MUx5sdYfv00qUNK7wgxkf5fvMqMTUW
nH01eTCPN2Cu7Nzya08DgA2dZZwVQ9pAeDkoCyWWoP1dsKnN5dA5lfGBAoGAdOhc
jiIFg/eP3yeBu94OezgqcINKIemLU+1lc6jj52G/DpMSquAdFm+wh97tENM8+6rK
RTvREsjh5B2l81307SPYPdDg1vjSomn0uXLqdDVxpLMaeAjzGaQZtEH5V7HnOuFm
y8yUDUPjFtgGF95OlqcWOFmSiRy4SVJ3ZB5nHKUCgYEAuZMHIqGt4WD+NDZ9AbU5
ZX7h1v84ZtSKbtRY6pCEnbuMwA0k7H0gYeZvhW9TqSqxknZtWaBnCYDwNOD1Vv/N
tUYRU46tQAdRGPb9Gc6h2sjTl8sis9Mls+3+Zad+M7aHSyDHoKiro5nTyv1K25qm
JxDyQhUbIcbT86LK0U/+OGw=
-----END PRIVATE KEY-----"#;

#[test]
fn client_caching_sha2_plaintext_rsa_full_auth_flow() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut io = WireIo::new(stream);
        let scramble: [u8; 20] = std::array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(3));
        // Greeting v10 (advertises plugin auth so client can send plugin name).
        let caps = dendro_mywire::codec::SERVER_CAPABILITIES;
        let mut greeting = Vec::new();
        greeting.push(10);
        greeting.extend_from_slice(b"8.0.36-test\0");
        greeting.extend_from_slice(&42u32.to_le_bytes());
        greeting.extend_from_slice(&scramble[..8]);
        greeting.push(0);
        greeting.extend_from_slice(&((caps & 0xFFFF) as u16).to_le_bytes());
        greeting.push(dendro_mywire::codec::UTF8MB4_GENERAL_CI);
        greeting.extend_from_slice(&2u16.to_le_bytes());
        greeting.extend_from_slice(&((caps >> 16) as u16).to_le_bytes());
        greeting.push(21);
        greeting.extend_from_slice(&[0u8; 10]);
        greeting.extend_from_slice(&scramble[8..]);
        greeting.push(0);
        greeting.extend_from_slice(b"caching_sha2_password\0");
        io.write_packet(&greeting).expect("greeting");
        io.flush().expect("flush greeting");

        let response = io.read_packet(1 << 20).expect("read").expect("resp");
        assert_eq!(response.seq, 1);
        assert!(response.payload.len() > 32);

        let mut switch = vec![0xFE];
        switch.extend_from_slice(b"caching_sha2_password\0");
        switch.extend_from_slice(&scramble);
        switch.push(0);
        io.write_packet(&switch).expect("auth switch");
        io.flush().expect("flush switch");

        let token = io.read_packet(1 << 20).expect("read").expect("token");
        assert_eq!(token.seq, 3);
        assert_eq!(token.payload.len(), 32);

        // Full authentication required (0x01 0x04).
        io.write_packet(&[0x01, 0x04]).expect("more data");
        io.flush().expect("flush more");

        let request = io.read_packet(1 << 20).expect("read").expect("req");
        assert_eq!(request.seq, 5);
        assert_eq!(request.payload, vec![0x02]);

        let mut key_packet = vec![0x01];
        key_packet.extend_from_slice(PUBLIC_PEM.as_bytes());
        io.write_packet(&key_packet).expect("public key");
        io.flush().expect("flush key");

        let encrypted = io.read_packet(1 << 20).expect("read").expect("encrypted");
        assert_eq!(encrypted.seq, 7);
        use rsa::pkcs8::DecodePrivateKey;
        let private = rsa::RsaPrivateKey::from_pkcs8_pem(PRIVATE_PEM).expect("private key");
        let decrypted = private
            .decrypt(rsa::Oaep::new::<sha1::Sha1>(), &encrypted.payload)
            .expect("decrypt");
        let mut expected = b"pass\0".to_vec();
        for (i, b) in expected.iter_mut().enumerate() {
            *b ^= scramble[i % scramble.len()];
        }
        assert_eq!(decrypted, expected);

        let ok = vec![0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        io.write_packet(&ok).expect("ok");
        io.flush().expect("flush ok");
    });

    let mut client = dendro_mywire::client::MyClient::connect(
        MyClientConfig::new(addr.to_string(), "root").with_password("pass"),
    )
    .expect("client connect through caching_sha2 RSA full auth");
    assert_eq!(client.connection_id(), 42);
    client.close();
    server.join().expect("server thread");
}
