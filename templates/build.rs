// `sqlx::migrate!()` embeds migrations/ when the crate compiles, and nothing tells
// cargo to recompile when a file there is added or changed; without this line a new
// migration stays out of the binary until some source file changes. An app with a
// build script of its own keeps that one and adds the line (the drift check looks for
// it in every crate that has a migrations/ directory).
fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
