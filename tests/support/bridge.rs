use serde_json::Value;
use std::{
    io::{BufRead, BufReader, BufWriter, Write},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

pub struct Bridge {
    child: Child,
    input: BufWriter<ChildStdin>,
    output: BufReader<ChildStdout>,
}
impl Bridge {
    pub fn new(kind: &str) -> Self {
        let variable = format!("RSDAVE_{}_BRIDGE", kind.to_ascii_uppercase());
        let path = std::env::var_os(variable).unwrap_or_else(|| {
            let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
            let workspace = if env!("CARGO_PKG_NAME") == "rsdave-test-provider" {
                manifest.join("../..")
            } else {
                manifest.to_owned()
            };
            workspace
                .join(format!(
                    "target/libdave-1.3-bridge/Release/rsdave_{kind}_bridge.exe"
                ))
                .into_os_string()
        });
        let mut child = Command::new(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("build the pinned interop bridges first");
        Self {
            input: BufWriter::new(child.stdin.take().unwrap()),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }
    pub fn call(&mut self, request: Value) -> Value {
        let mut response = self.request(&request);
        assert_eq!(
            response["ok"], true,
            "bridge command failed: {}",
            response["error"]
        );
        response["result"].take()
    }
    /// Pipeline independent requests while draining responses to avoid pipe deadlock.
    #[allow(dead_code)]
    pub fn call_many(&mut self, requests: &[Value]) -> Vec<Value> {
        self.request_many(requests)
            .into_iter()
            .map(|mut response| {
                assert_eq!(
                    response["ok"], true,
                    "bridge command failed: {}",
                    response["error"]
                );
                response["result"].take()
            })
            .collect()
    }
    #[allow(dead_code)]
    pub fn request_many(&mut self, requests: &[Value]) -> Vec<Value> {
        let input = &mut self.input;
        let output = &mut self.output;
        let responses = std::thread::scope(|scope| {
            let writer = scope.spawn(|| -> std::io::Result<()> {
                for request in requests {
                    serde_json::to_writer(&mut *input, request)?;
                    input.write_all(b"\n")?;
                }
                input.flush()
            });
            let mut responses = Vec::with_capacity(requests.len());
            for _ in requests {
                let mut line = String::new();
                output.read_line(&mut line).expect("bridge output failed");
                responses.push(line);
            }
            writer
                .join()
                .expect("bridge writer panicked")
                .expect("bridge input failed");
            responses
        });
        responses
            .into_iter()
            .map(|line| serde_json::from_str(&line).expect("bridge returned invalid JSON"))
            .collect()
    }

    pub fn request(&mut self, request: &Value) -> Value {
        serde_json::to_writer(&mut self.input, request).unwrap();
        self.input.write_all(b"\n").unwrap();
        self.input.flush().unwrap();
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        serde_json::from_str(&line).expect("bridge returned invalid JSON")
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
