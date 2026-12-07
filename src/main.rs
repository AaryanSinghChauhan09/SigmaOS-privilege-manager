use sigmaos_privilege_manager::{CommandMatch, PrivilegeLevel, PrivilegeManager, PrivilegeRule};
use std::path::PathBuf;
use std::process;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <command> [args]", args[0]);
        eprintln!("Commands:");
        eprintln!("  add-rule <user> <command> <level> - Add privilege rule");
        eprintln!("  remove-rule <id> - Remove privilege rule");
        eprintln!("  list-rules - List all rules");
        eprintln!("  list-rules-for-user <user> - List rules for user");
        eprintln!("  list-rules-for-group <group> - List rules for group");
        eprintln!("  can-execute <user> <command> - Check if user can execute command");
        eprintln!("  needs-password <user> <command> - Check if password is needed");
        eprintln!("  set-default-level <level> - Set default privilege level");
        eprintln!("  set-require-password <true|false> - Set password requirement");
        eprintln!("  set-log-commands <true|false> - Set command logging");
        eprintln!("  set-nopasswd <id> <true|false> - Set nopasswd flag");
        eprintln!("  set-noexec <id> <true|false> - Set noexec flag");
        eprintln!("  set-group <id> <group> - Set group for rule");
        process::exit(1);
    }

    let state_path = dirs::state_dir()
        .map(|p| p.join("sigmaos/privileges.json"))
        .unwrap_or_else(|| PathBuf::from("/var/lib/sigmaos/privileges.json"));

    let mut manager = match PrivilegeManager::new(state_path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("Failed to initialize privilege manager: {}", e);
            process::exit(1);
        }
    };

    let result = match args[1].as_str() {
        "add-rule" => {
            if args.len() < 5 {
                eprintln!("Usage: {} add-rule <user> <command> <level>", args[0]);
                process::exit(1);
            }
            let user = &args[2];
            let command = &args[3];
            let level = match PrivilegeLevel::from_str(&args[4]) {
                Some(l) => l,
                None => {
                    eprintln!("Invalid privilege level. Use: none, user, admin, root");
                    process::exit(1);
                }
            };
            let command_match = CommandMatch::Exact(command.clone());
            let rule = PrivilegeRule::new(user.clone(), command_match, level);
            manager.add_rule(rule)?;
            manager.save()?;
            println!("Privilege rule added successfully");
            Ok(())
        }
        "remove-rule" => {
            if args.len() < 3 {
                eprintln!("Usage: {} remove-rule <id>", args[0]);
                process::exit(1);
            }
            let removed = manager.remove_rule(&args[2])?;
            if removed {
                manager.save()?;
                println!("Privilege rule removed successfully");
            } else {
                eprintln!("Rule not found");
                process::exit(1);
            }
            Ok(())
        }
        "list-rules" => {
            let rules = manager.list_rules();
            println!("Privilege Rules:");
            for rule in rules {
                println!(
                    "  {}: {} -> {:?} ({:?})",
                    rule.id, rule.user, rule.command_match, rule.privilege_level
                );
            }
            Ok(())
        }
        "list-rules-for-user" => {
            if args.len() < 3 {
                eprintln!("Usage: {} list-rules-for-user <user>", args[0]);
                process::exit(1);
            }
            let rules = manager.list_rules_for_user(&args[2]);
            println!("Rules for user {}:", args[2]);
            for rule in rules {
                println!(
                    "  {}: {:?} ({:?})",
                    rule.id, rule.command_match, rule.privilege_level
                );
            }
            Ok(())
        }
        "list-rules-for-group" => {
            if args.len() < 3 {
                eprintln!("Usage: {} list-rules-for-group <group>", args[0]);
                process::exit(1);
            }
            let rules = manager.list_rules_for_group(&args[2]);
            println!("Rules for group {}:", args[2]);
            for rule in rules {
                println!(
                    "  {}: {:?} ({:?})",
                    rule.id, rule.command_match, rule.privilege_level
                );
            }
            Ok(())
        }
        "can-execute" => {
            if args.len() < 4 {
                eprintln!("Usage: {} can-execute <user> <command>", args[0]);
                process::exit(1);
            }
            let level = manager.can_execute(&args[2], &args[3], &[])?;
            println!("Privilege level: {}", level.as_str());
            Ok(())
        }
        "needs-password" => {
            if args.len() < 4 {
                eprintln!("Usage: {} needs-password <user> <command>", args[0]);
                process::exit(1);
            }
            let needs = manager.needs_password(&args[2], &args[3], &[])?;
            println!("Needs password: {}", needs);
            Ok(())
        }
        "set-default-level" => {
            if args.len() < 3 {
                eprintln!("Usage: {} set-default-level <level>", args[0]);
                process::exit(1);
            }
            let level = match PrivilegeLevel::from_str(&args[2]) {
                Some(l) => l,
                None => {
                    eprintln!("Invalid privilege level");
                    process::exit(1);
                }
            };
            manager.set_default_privilege_level(level);
            manager.save()?;
            println!("Default privilege level set successfully");
            Ok(())
        }
        "set-require-password" => {
            if args.len() < 3 {
                eprintln!("Usage: {} set-require-password <true|false>", args[0]);
                process::exit(1);
            }
            let require = args[2].to_lowercase() == "true";
            manager.set_require_password(require);
            manager.save()?;
            println!("Password requirement set to {}", require);
            Ok(())
        }
        "set-log-commands" => {
            if args.len() < 3 {
                eprintln!("Usage: {} set-log-commands <true|false>", args[0]);
                process::exit(1);
            }
            let log = args[2].to_lowercase() == "true";
            manager.set_log_commands(log);
            manager.save()?;
            println!("Command logging set to {}", log);
            Ok(())
        }
        "set-nopasswd" => {
            if args.len() < 4 {
                eprintln!("Usage: {} set-nopasswd <id> <true|false>", args[0]);
                process::exit(1);
            }
            let nopasswd = args[3].to_lowercase() == "true";
            if let Some(rule) = manager.get_rule_mut(&args[2]) {
                rule.set_nopasswd(nopasswd);
                manager.save()?;
                println!("Nopasswd flag set successfully");
            } else {
                eprintln!("Rule not found");
                process::exit(1);
            }
            Ok(())
        }
        "set-noexec" => {
            if args.len() < 4 {
                eprintln!("Usage: {} set-noexec <id> <true|false>", args[0]);
                process::exit(1);
            }
            let noexec = args[3].to_lowercase() == "true";
            if let Some(rule) = manager.get_rule_mut(&args[2]) {
                rule.set_noexec(noexec);
                manager.save()?;
                println!("Noexec flag set successfully");
            } else {
                eprintln!("Rule not found");
                process::exit(1);
            }
            Ok(())
        }
        "set-group" => {
            if args.len() < 4 {
                eprintln!("Usage: {} set-group <id> <group>", args[0]);
                process::exit(1);
            }
            if let Some(rule) = manager.get_rule_mut(&args[2]) {
                rule.set_group(args[3].clone());
                manager.save()?;
                println!("Group set successfully");
            } else {
                eprintln!("Rule not found");
                process::exit(1);
            }
            Ok(())
        }
        _ => {
            eprintln!("Unknown command: {}", args[1]);
            process::exit(1);
        }
    };

    result
}
