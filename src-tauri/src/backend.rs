#[cfg(debug_assertions)]
use std::{
    io::{
        BufRead,
        BufReader,
        Write,
    },
    path::PathBuf,
    process::{
        Child,
        ChildStdin,
        ChildStdout,
        Command,
        Stdio,
    },
};

use tauri::AppHandle;

#[cfg(debug_assertions)]
pub type ProcessingChild =
    std::process::Child;

#[cfg(not(debug_assertions))]
pub type ProcessingChild =
    tauri_plugin_shell::process::CommandChild;


#[cfg(debug_assertions)]
pub struct MetadataBackend {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    request_id: u64,
}


#[cfg(not(debug_assertions))]
pub struct MetadataBackend {
    child:
        tauri_plugin_shell::process::CommandChild,

    receiver:
        tauri::async_runtime::Receiver<
            tauri_plugin_shell::process::CommandEvent,
        >,

    request_id: u64,
}


#[cfg(debug_assertions)]
impl MetadataBackend {
    pub fn request(
        &mut self,
        command: &str,
        payload: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.request_id += 1;

        let request =
            serde_json::json!({
                "id": self.request_id,
                "command": command,
                "payload": payload,
            });

        serde_json::to_writer(
            &mut self.stdin,
            &request,
        )
        .map_err(|error| {
            format!(
                "Could not serialize metadata request: {error}"
            )
        })?;

        self.stdin
            .write_all(b"\n")
            .map_err(|error| {
                format!(
                    "Could not write metadata request: {error}"
                )
            })?;

        self.stdin
            .flush()
            .map_err(|error| {
                format!(
                    "Could not flush metadata request: {error}"
                )
            })?;

        let mut line =
            String::new();

        self.stdout
            .read_line(&mut line)
            .map_err(|error| {
                format!(
                    "Could not read metadata response: {error}"
                )
            })?;

        if line.is_empty() {
            return Err(
                "Metadata backend terminated unexpectedly."
                    .to_string(),
            );
        }

        let response:
            serde_json::Value =
                serde_json::from_str(&line)
                    .map_err(|error| {
                        format!(
                            "Invalid metadata response: {error}"
                        )
                    })?;

        if response["id"]
            != serde_json::json!(self.request_id)
        {
            return Err(
                "Metadata backend returned an unexpected response ID."
                    .to_string(),
            );
        }

        response
            .get("result")
            .cloned()
            .ok_or_else(|| {
                "Metadata response did not contain a result."
                    .to_string()
            })
    }


    pub fn stop(
        mut self,
    ) -> Result<(), String> {
        match self.child.try_wait() {
            Ok(Some(_)) =>
                return Ok(()),

            Ok(None) => {}

            Err(error) =>
                return Err(
                    format!(
                        "Failed to inspect metadata backend: {error}"
                    ),
                ),
        }

        self.child
            .kill()
            .map_err(|error| {
                format!(
                    "Failed to stop metadata backend: {error}"
                )
            })?;

        self.child
            .wait()
            .map_err(|error| {
                format!(
                    "Failed to reap metadata backend: {error}"
                )
            })?;

        Ok(())
    }
}


#[cfg(not(debug_assertions))]
impl MetadataBackend {
    pub fn request(
        &mut self,
        command: &str,
        payload: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.request_id += 1;

        let request = serde_json::json!({
            "id": self.request_id,
            "command": command,
            "payload": payload,
        });

        let mut bytes =
            serde_json::to_vec(&request)
                .map_err(|error| {
                    format!(
                        "Could not serialize metadata request: {error}"
                    )
                })?;

        bytes.push(b'\n');

        self.child
            .write(&bytes)
            .map_err(|error| {
                format!(
                    "Could not write metadata request: {error}"
                )
            })?;

        let request_id =
            self.request_id;

        tauri::async_runtime::block_on(
            async {
                while let Some(event) =
                    self.receiver.recv().await
                {
                    match event {
                        tauri_plugin_shell::process::CommandEvent::Stdout(
                            bytes,
                        ) => {
                            let line =
                                String::from_utf8_lossy(
                                    &bytes,
                                );

                            if line.trim().is_empty() {
                                continue;
                            }

                            let response:
                                serde_json::Value =
                                serde_json::from_str(
                                    line.trim(),
                                )
                                .map_err(
                                    |error| {
                                        format!(
                                            "Invalid metadata response: {error}"
                                        )
                                    },
                                )?;

                            if response["id"]
                                != serde_json::json!(
                                    request_id
                                )
                            {
                                return Err(
                                    "Metadata backend returned an unexpected response ID."
                                        .to_string(),
                                );
                            }

                            return response
                                .get("result")
                                .cloned()
                                .ok_or_else(|| {
                                    "Metadata response did not contain a result."
                                        .to_string()
                                });
                        }

                        tauri_plugin_shell::process::CommandEvent::Stderr(
                            bytes,
                        ) => {
                            let line =
                                String::from_utf8_lossy(
                                    &bytes,
                                );

                            if !line.trim().is_empty() {
                                eprintln!(
                                    "{}",
                                    line.trim()
                                );
                            }
                        }

                        tauri_plugin_shell::process::CommandEvent::Error(
                            error,
                        ) => {
                            return Err(
                                format!(
                                    "Metadata backend error: {error}"
                                ),
                            );
                        }

                        tauri_plugin_shell::process::CommandEvent::Terminated(
                            payload,
                        ) => {
                            return Err(
                                format!(
                                    "Metadata backend terminated unexpectedly: {payload:?}"
                                ),
                            );
                        }

                        _ => {}
                    }
                }

                Err(
                    "Metadata backend closed unexpectedly."
                        .to_string(),
                )
            },
        )
    }

    pub fn stop(
        self,
    ) -> Result<(), String> {
        self.child
            .kill()
            .map_err(|error| {
                format!(
                    "Failed to stop metadata backend: {error}"
                )
            })
    }
}


#[cfg(debug_assertions)]
fn repository_root() -> PathBuf {
    std::path::Path::new(
        env!("CARGO_MANIFEST_DIR"),
    )
    .parent()
    .expect(
        "src-tauri should have a parent directory",
    )
    .to_path_buf()
}


pub fn kill_processing_child(
    child: ProcessingChild,
) -> Result<(), String> {
    #[cfg(debug_assertions)]
    {
        let mut child = child;

        match child.try_wait() {
            Ok(Some(_)) => {
                return Ok(());
            }

            Ok(None) => {}

            Err(error) => {
                return Err(
                    format!(
                        "Failed to inspect Python backend: {error}"
                    ),
                );
            }
        }

        child
            .kill()
            .map_err(|error| {
                format!(
                    "Failed to stop Python backend: {error}"
                )
            })?;

        child
            .wait()
            .map_err(|error| {
                format!(
                    "Failed to reap Python backend: {error}"
                )
            })?;

        Ok(())
    }

    #[cfg(not(debug_assertions))]
    {
        child
            .kill()
            .map_err(|error| {
                format!(
                    "Failed to stop Python sidecar: {error}"
                )
            })
    }
}


#[cfg(debug_assertions)]
fn development_backend_executable() -> PathBuf {
    let repository_root =
        repository_root();

    #[cfg(target_os = "windows")]
    {
        repository_root
            .join(".venv")
            .join("Scripts")
            .join(
                "openbis-upload-helper.exe",
            )
    }

    #[cfg(not(target_os = "windows"))]
    {
        repository_root
            .join(".venv")
            .join("bin")
            .join(
                "openbis-upload-helper",
            )
    }
}


#[cfg(debug_assertions)]
pub fn start_metadata_backend(
    _app: &AppHandle,
) -> Result<MetadataBackend, String> {
    let mut child =
        Command::new(
            development_backend_executable(),
        )
        .arg("metadata")
        .env("OUH_TIMING", "1")
        .env("PYTHONUNBUFFERED", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            format!(
                "Failed to start metadata backend: {error}"
            )
        })?;

    let stdin =
        child
            .stdin
            .take()
            .ok_or(
                "Could not open metadata backend stdin.",
            )?;

    let stdout =
        child
            .stdout
            .take()
            .ok_or(
                "Could not open metadata backend stdout.",
            )?;

    let stderr =
        child
            .stderr
            .take()
            .ok_or(
                "Could not open metadata backend stderr.",
            )?;

    /*
     * Drain stderr continuously. Otherwise enough
     * timing/error output could eventually fill the
     * pipe and block the persistent Python process.
     */
    std::thread::spawn(
        move || {
            let reader =
                BufReader::new(stderr);

            for line in reader
                .lines()
                .map_while(Result::ok)
            {
                eprintln!("{line}");
            }
        },
    );

    Ok(
        MetadataBackend {
            child,
            stdin,
            stdout:
                BufReader::new(stdout),
            request_id: 0,
        },
    )
}


#[cfg(not(debug_assertions))]
pub fn start_metadata_backend(
    app: &AppHandle,
) -> Result<MetadataBackend, String> {
    use tauri_plugin_shell::ShellExt;

    let command =
        app
            .shell()
            .sidecar(
                "openbis-helper-python",
            )
            .map_err(|error| {
                format!(
                    "Could not resolve metadata sidecar: {error}"
                )
            })?
            .arg("metadata")
            .env(
                "PYTHONUNBUFFERED",
                "1",
            );

    let (
        receiver,
        child,
    ) =
        command
            .spawn()
            .map_err(|error| {
                format!(
                    "Failed to start metadata backend: {error}"
                )
            })?;

    Ok(
        MetadataBackend {
            child,
            receiver,
            request_id: 0,
        },
    )
}
