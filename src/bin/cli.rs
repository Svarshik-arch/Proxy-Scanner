//! Консольная версия Netlore: `netlore-cli <команда> …` (см. `help`).

fn main() {
    netlore::migrate::run();
    std::process::exit(netlore::cli::main_from_env());
}
