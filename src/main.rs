use std::env; use std::fs; use std::path::PathBuf;
fn state_path() -> PathBuf { dirs::state_dir().map(|p| p.join("sigmaos/privilege.json")).unwrap_or_else(|| PathBuf::from("/var/lib/sigmaos/privilege.json")) }
fn load() -> sigmaos_privilege_manager::PrivilegeConfig {
    let path = state_path();
    if path.exists() { sigmaos_privilege_manager::PrivilegeConfig::from_json(&fs::read_to_string(&path).unwrap()).unwrap_or_else(|_| sigmaos_privilege_manager::PrivilegeConfig::new()) }
    else { sigmaos_privilege_manager::PrivilegeConfig::new() }
}
fn save(cfg: &sigmaos_privilege_manager::PrivilegeConfig) -> Result<(), Box<dyn std::error::Error>> {
    let path = state_path();
    if let Some(parent) = path.parent() { fs::create_dir_all(parent)?; }
    fs::write(&path, cfg.to_json()?)?;
    Ok(())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() { eprintln!("usage: sigmaos-privilege-manager <command>\ncommands: add list remove check path"); return Ok(()); }
    match args[0].as_str() {
        "add" => {
            if args.len() < 5 { return Err("usage: sigmaos-privilege-manager add <id> <user> <command> <nopasswd>".into()); }
            let mut cfg = load();
            cfg.add_rule(sigmaos_privilege_manager::PrivilegeRule { id: args[1].clone(), user: args[2].clone(), command: args[3].clone(), nopasswd: args[4] == "true" })?;
            save(&cfg)?;
            println!("rule '{}' added", args[1]);
        }
        "list" => { for rule in load().list_rules() { println!("{}: {} -> {} {}", rule.id, rule.user, rule.command, if rule.nopasswd { "[NOPASSWD]" } else { "" }); } }
        "remove" => {
            if args.len() != 2 { return Err("usage: sigmaos-privilege-manager remove <id>".into()); }
            let mut cfg = load();
            cfg.rules.remove(&args[1]);
            save(&cfg)?;
            println!("rule '{}' removed", args[1]);
        }
        "check" => {
            if args.len() < 3 { return Err("usage: sigmaos-privilege-manager check <user> <command>".into()); }
            let cfg = load();
            let allowed = cfg.rules.values().any(|r| r.user == args[1] && r.command == args[2]);
            println!("{}: {}", args[2], if allowed { "ALLOWED" } else { "DENIED" });
        }
        "path" => println!("{}", state_path().display()),
        _ => return Err(format!("unknown command: {}", args[0]).into()),
    }
    Ok(())
}
