#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    sheath::run_unpipe().await
}
