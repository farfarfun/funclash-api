use rquickjs::{function::Rest, Ctx, Function, Object, Result, Value};

pub fn install(ctx: &Ctx<'_>) -> Result<()> {
    let console = Object::new(ctx.clone())?;
    // Profile scripts may log the entire subscription, including credentials.
    for level in ["log", "info", "warn", "error", "debug", "trace"] {
        console.set(level, Function::new(ctx.clone(), |_: Rest<Value<'_>>| ())?)?;
    }
    ctx.globals().set("console", console)
}
