use crate::session::Stream;
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    io,
    os::windows::io::AsRawHandle,
    ptr::{null, null_mut},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation,
    },
    Security::{Authorization::*, Cryptography::*, *},
    System::{
        Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE},
        Threading::{
            CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, GetCurrentProcess, OpenProcessToken,
        },
    },
};

pub fn detach_daemon(cmd: &mut std::process::Command) {
    use std::os::windows::process::CommandExt;
    // Prevent background `serve` from inheriting caller stdio pipes (e.g. scripts/tests).
    for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: clearing HANDLE_FLAG_INHERIT on current std handles keeps them usable
        // in this process while preventing child processes from holding caller pipes open.
        unsafe {
            let h = GetStdHandle(id);
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                let _ = SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
    cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
}

fn sid_string(sid: PSID) -> Result<String> {
    // SAFETY: callers keep the token buffer or security descriptor alive through conversion.
    unsafe {
        let mut ptr = null_mut();
        ensure!(
            ConvertSidToStringSidW(sid, &mut ptr) != 0,
            "cannot read SID"
        );
        let mut n = 0;
        while *ptr.add(n) != 0 {
            n += 1
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, n));
        LocalFree(ptr.cast());
        Ok(s)
    }
}
fn owner() -> Result<String> {
    // SAFETY: TOKEN_USER is pointer-aligned. The buffer also holds the SID returned by Windows.
    unsafe {
        let mut token = null_mut();
        ensure!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0,
            "cannot open user token"
        );
        let mut size = 0;
        let mut buf = [0usize; 256];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf) as u32,
            &mut size,
        );
        CloseHandle(token);
        ensure!(ok != 0, "cannot query current user");
        sid_string((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}
fn name(path: &str, user: &str) -> String {
    let key = Sha256::digest(format!(
        "{user}\0{}",
        path.to_lowercase().replace('/', "\\")
    ));
    format!(r"\\.\pipe\tunless-rust-{}", hex::encode(&key[..20]))
}
pub fn server(path: &str, first: bool) -> Result<NamedPipeServer> {
    let me = owner()?;
    let s: Vec<u16> = format!("O:{me}D:P(A;;GA;;;{me})\0")
        .encode_utf16()
        .collect();
    // SAFETY: the security descriptor is released after synchronous pipe creation.
    unsafe {
        let mut sd = null_mut();
        ensure!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                s.as_ptr(),
                1,
                &mut sd,
                null_mut()
            ) != 0,
            "pipe permissions unavailable"
        );
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let pipe = ServerOptions::new()
            .reject_remote_clients(true)
            .first_pipe_instance(first)
            .create_with_security_attributes_raw(
                name(path, &me),
                std::ptr::from_mut(&mut attrs).cast(),
            );
        LocalFree(sd);
        Ok(pipe?)
    }
}
pub async fn dial(path: &str) -> Result<Stream> {
    let me = owner()?;
    let pipe_name = name(path, &me);
    let client = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            match ClientOptions::new().open(&pipe_name) {
                Ok(c) => return Ok::<_, io::Error>(c),
                Err(e) if e.raw_os_error() == Some(231) => {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await
                }
                Err(e) => return Err(e),
            }
        }
    })
    .await??;
    // SAFETY: GetSecurityInfo returns the SID within the descriptor. Copy before freeing.
    unsafe {
        let mut sd = null_mut();
        let mut sid = null_mut();
        let status = GetSecurityInfo(
            client.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut sid,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        );
        ensure!(status == 0 && !sid.is_null(), "cannot inspect Tunless pipe");
        let actual = sid_string(sid);
        LocalFree(sd);
        ensure!(actual? == me, "unexpected service owner");
    }
    Ok(bridge(Box::new(client)))
}
// Windows byte pipes have no half-close. A zero length marks EOF in one direction.
pub fn bridge(pipe: Stream) -> Stream {
    let (client, server) = tokio::io::duplex(65536);
    let (mut r, mut w) = tokio::io::split(pipe);
    let (mut src, mut dst) = tokio::io::split(server);
    tokio::spawn(async move {
        let outgoing = async {
            let mut buf = [0; 16384];
            loop {
                let n = src.read(&mut buf).await?;
                w.write_u16(n as u16).await?;
                if n == 0 {
                    return Ok::<_, io::Error>(());
                }
                w.write_all(&buf[..n]).await?;
            }
        };
        let incoming = async {
            loop {
                let n = r.read_u16().await?;
                if n == 0 {
                    return dst.shutdown().await;
                }
                let mut data = vec![0; n as usize];
                r.read_exact(&mut data).await?;
                dst.write_all(&data).await?;
            }
        };
        let _ = tokio::try_join!(incoming, outgoing);
    });
    Box::new(client)
}
pub fn protect(input: &[u8], encode: bool) -> Result<Vec<u8>> {
    const MAGIC: &[u8] = b"TUNLESS-DPAPI\x01";
    let input = if encode {
        input
    } else {
        input.strip_prefix(MAGIC).context("expected DPAPI state")?
    };
    let data = CRYPT_INTEGER_BLOB {
        cbData: input.len().try_into()?,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: DPAPI borrows the input and owns the returned buffer until LocalFree.
    unsafe {
        let ok = if encode {
            CryptProtectData(
                &data,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &data,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        ensure!(ok != 0 && !out.pbData.is_null(), "DPAPI operation failed");
        let bytes = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let mut v = if encode { MAGIC.to_vec() } else { vec![] };
        v.extend_from_slice(bytes);
        bytes.fill(0);
        LocalFree(out.pbData.cast());
        Ok(v)
    }
}

pub async fn agent() -> Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    let path =
        std::env::var("SSH_AUTH_SOCK").unwrap_or_else(|_| r"\\.\pipe\openssh-ssh-agent".into());
    ensure!(
        path.to_ascii_lowercase().starts_with(r"\\.\pipe\"),
        "SSH_AUTH_SOCK must be a local named pipe"
    );
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            match ClientOptions::new().open(&path) {
                Ok(s) => return Ok(s),
                Err(e) if e.raw_os_error() == Some(231) => {
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await
                }
                Err(e) => return Err(e.into()),
            }
        }
    })
    .await?
}
