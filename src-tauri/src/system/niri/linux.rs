//! niri назначает id только после показа окна. Никогда не оперируем окном в фокусе.
use std::os::unix::fs::FileTypeExt;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::{sleep, timeout};

use crate::error::{AppError, Result};

pub(super) fn socket_path() -> Option<PathBuf> {
    let path = PathBuf::from(std::env::var_os("NIRI_SOCKET")?);
    path.metadata()
        .ok()?
        .file_type()
        .is_socket()
        .then_some(path)
}

type Socket = BufReader<UnixStream>;

async fn request(socket: &mut Socket, message: Value) -> Result<Value> {
    let mut line = message.to_string();
    line.push('\n');
    socket.get_mut().write_all(line.as_bytes()).await?;
    line.clear();
    socket.read_line(&mut line).await?;
    let reply: std::result::Result<Value, String> =
        serde_json::from_str(&line).map_err(|why| AppError::io(format!("niri: {why}")))?;
    reply.map_err(|why| AppError::io(format!("niri: {why}")))
}

fn window_id(reply: &Value, pid: u32) -> Option<u64> {
    reply["Windows"]
        .as_array()?
        .iter()
        .find(|w| w["pid"] == pid && w["app_id"] == crate::paths::APP_NAME)?["id"]
        .as_u64()
}

async fn switch(socket: &mut Socket, floating: bool) -> Result<()> {
    let id = loop {
        let reply = request(socket, json!("Windows")).await?;
        if let Some(id) = window_id(&reply, std::process::id()) {
            break id;
        }
        sleep(Duration::from_millis(60)).await;
    };
    let action = if floating {
        "MoveWindowToFloating"
    } else {
        "MoveWindowToTiling"
    };
    request(socket, json!({"Action":{(action):{"id":id}}})).await?;
    if floating {
        // Размер плитки niri по умолчанию переносит в плавающий слой.
        for (axis, size) in [("SetWindowWidth", 1000), ("SetWindowHeight", 700)] {
            request(
                socket,
                json!({"Action":{(axis):{"id":id,"change":{"SetFixed":size}}}}),
            )
            .await?;
        }
    }
    Ok(())
}

pub(super) async fn apply(path: PathBuf, floating: bool) -> Result<()> {
    timeout(Duration::from_secs(2), async {
        let mut socket = BufReader::new(UnixStream::connect(path).await?);
        switch(&mut socket, floating).await
    })
    .await
    .map_err(|_| AppError::io("niri не подтвердил переключение окна"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_main_window_is_eligible() {
        let reply = json!({"Windows":[
            {"id": 7, "pid": 2, "app_id": crate::paths::APP_NAME, "is_focused": true},
            {"id": 8, "pid": 3, "app_id": "other"},
            {"id": 9, "pid": 3, "app_id": crate::paths::APP_NAME}
        ]});
        assert_eq!(window_id(&reply, 3), Some(9));
        assert_eq!(window_id(&reply, 4), None);
    }

    #[tokio::test]
    async fn switch_targets_only_the_mapped_window_and_resizes_only_when_floating() {
        for floating in [true, false] {
            let (client, server) = UnixStream::pair().unwrap();
            let server = tokio::spawn(async move {
                let mut socket = BufReader::new(server);
                let mut actions = Vec::new();
                let mut mapped = false;
                loop {
                    let mut line = String::new();
                    if socket.read_line(&mut line).await.unwrap() == 0 {
                        break;
                    }
                    let message: Value = serde_json::from_str(&line).unwrap();
                    let response = if message == "Windows" {
                        if mapped {
                            json!({"Windows":[{"id":42,"pid":std::process::id(),"app_id":crate::paths::APP_NAME}]})
                        } else {
                            mapped = true;
                            json!({"Windows":[]})
                        }
                    } else {
                        actions.push(message["Action"].clone());
                        json!("Handled")
                    };
                    let answer = format!("{}\n", json!({"Ok":response}));
                    socket.get_mut().write_all(answer.as_bytes()).await.unwrap();
                }
                actions
            });
            switch(&mut BufReader::new(client), floating).await.unwrap();
            let actions = server.await.unwrap();
            if floating {
                assert_eq!(
                    actions,
                    vec![
                        json!({"MoveWindowToFloating":{"id":42}}),
                        json!({"SetWindowWidth":{"id":42,"change":{"SetFixed":1000}}}),
                        json!({"SetWindowHeight":{"id":42,"change":{"SetFixed":700}}}),
                    ]
                );
            } else {
                assert_eq!(actions, vec![json!({"MoveWindowToTiling":{"id":42}})]);
            }
        }
    }
}
