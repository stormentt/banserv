fn main() -> anyhow::Result<()> {
    prost_build::compile_protos(&["protos/messages.proto"], &["src/"])?;
    Ok(())
}
