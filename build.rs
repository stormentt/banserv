fn main() -> anyhow::Result<()> {
    prost_build::compile_protos(&["messages.proto"], &["src/messages/"])?;
    Ok(())
}
