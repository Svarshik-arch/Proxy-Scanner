//! Переход со старого названия (Proxy Scanner): файлы и папки `proxy-scanner-*`
//! рядом с программой и в профиле получают имена `netlore-*`. Ничего не затирается:
//! если файл с новым именем уже есть, старый остаётся как был.

use std::path::{Path, PathBuf};

const OLD: &str = "proxy-scanner";
const NEW: &str = "netlore";

/// Новое имя для старого, или None — не трогать (сами программы и скрипты запуска).
pub fn new_name(old: &str) -> Option<String> {
    let rest = old.strip_prefix(OLD).or_else(|| old.strip_prefix(&format!(".{OLD}")).map(|_| ""))?;
    if old.starts_with('.') {
        return Some(format!(".{NEW}{}", &old[OLD.len() + 1..]));
    }
    // Исполняемые файлы и скрипты запуска старой версии оставляем.
    let base = rest.trim_end_matches(".exe");
    if base.is_empty() || base == "-cli" || [".sh", ".ps1", ".cmd"].contains(&rest) {
        return None;
    }
    rest.starts_with('-').then(|| format!("{NEW}{rest}"))
}

fn rename_in(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(n) = new_name(&name) {
            let to = dir.join(n);
            if !to.exists() {
                let _ = std::fs::rename(e.path(), to);
            }
        }
    }
}

fn move_dir(from: PathBuf, to: PathBuf) {
    if from.is_dir() && !to.exists() {
        let _ = std::fs::rename(&from, &to);
    }
    if to.is_dir() {
        rename_in(&to);
    }
}

pub fn run() {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        rename_in(dir);
    }
    // Профиль пользователя: сессия, если рядом с программой нельзя писать.
    if let Some(base) = std::env::var_os("APPDATA").or_else(|| std::env::var_os("HOME")).map(PathBuf::from) {
        move_dir(base.join(OLD), base.join(NEW));
    }
    // Настройки окна (eframe): ~/.local/share/<имя> в Linux.
    let xdg = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")));
    if let Some(x) = xdg {
        move_dir(x.join(OLD), x.join(NEW));
    }
}

#[cfg(test)]
mod tests {
    use super::new_name;

    #[test]
    fn names() {
        assert_eq!(new_name("proxy-scanner-session.json").as_deref(), Some("netlore-session.json"));
        assert_eq!(new_name("proxy-scanner-vault.key").as_deref(), Some("netlore-vault.key"));
        assert_eq!(new_name("proxy-scanner-configs").as_deref(), Some("netlore-configs"));
        assert_eq!(new_name(".proxy-scanner-write-test").as_deref(), Some(".netlore-write-test"));
        for keep in ["proxy-scanner", "proxy-scanner.exe", "proxy-scanner-cli", "proxy-scanner-cli.exe", "proxy-scanner.sh", "proxy-scanner.ps1", "proxy-scanner.cmd", "other.txt"] {
            assert_eq!(new_name(keep), None, "{keep}");
        }
    }
}
