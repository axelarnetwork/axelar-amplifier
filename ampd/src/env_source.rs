//! Environment variables as a config source, shared by ampd and the handlers.

use config::{ConfigError, Map, Source, Value};
use tracing::warn;

/// The environment variables with a given prefix, e.g. `AMPD_TM_JSONRPC` for `tm_jsonrpc`.
/// A double underscore separates the levels of nested fields: `AMPD_BROADCAST__CHAIN_ID` sets
/// `broadcast.chain_id`.
///
/// When a variable sets a field and others set something below it, such as
/// `AMPD_SUI_HANDLER_RPC_HEADERS` and `AMPD_SUI_HANDLER_RPC_HEADERS__X_TOKEN`, the field wins and
/// the others are ignored with a warning. The `config` crate would keep one of them at random.
#[derive(Clone, Debug)]
pub struct Environment {
    prefix: String,
    inner: config::Environment,
}

impl Environment {
    pub fn with_prefix(prefix: &str) -> Self {
        Self {
            prefix: prefix.to_string(),
            inner: config::Environment::with_prefix(prefix)
                .prefix_separator("_")
                .separator("__"),
        }
    }

    /// Reads the variables from `source` instead of the process environment.
    #[cfg(test)]
    fn source(self, source: Map<String, String>) -> Self {
        Self {
            inner: self.inner.source(Some(source)),
            ..self
        }
    }

    fn var_name(&self, key: &str) -> String {
        format!("{}_{}", self.prefix, key.replace('.', "__")).to_uppercase()
    }
}

impl Source for Environment {
    fn clone_into_box(&self) -> Box<dyn Source + Send + Sync> {
        Box::new(self.clone())
    }

    fn collect(&self) -> Result<Map<String, Value>, ConfigError> {
        let mut values = self.inner.collect()?;

        let mut ignored: Vec<(String, String)> = values
            .keys()
            .filter_map(|key| {
                values
                    .keys()
                    .filter(|parent| key.starts_with(&format!("{parent}.")))
                    .min()
                    .map(|parent| (key.clone(), parent.clone()))
            })
            .collect();
        ignored.sort();

        for (key, parent) in ignored {
            values.remove(&key);
            // names only: the values may carry credentials
            warn!(
                "ignoring environment variable {} because {} is set",
                self.var_name(&key),
                self.var_name(&parent)
            );
        }

        Ok(values)
    }
}

#[cfg(test)]
mod tests {
    use config::{Config, Map};
    use tracing_test::traced_test;

    use super::Environment;

    fn env(vars: &[(&str, &str)]) -> Environment {
        Environment::with_prefix("TEST").source(
            vars.iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect::<Map<_, _>>(),
        )
    }

    #[test]
    fn sets_top_level_and_nested_fields() {
        let config = Config::builder()
            .add_source(env(&[
                ("TEST_TOP_LEVEL", "a"),
                ("TEST_SECTION__FIELD_NAME", "b"),
            ]))
            .build()
            .unwrap();

        assert_eq!(config.get_string("top_level").unwrap(), "a");
        assert_eq!(config.get_string("section.field_name").unwrap(), "b");
    }

    #[test]
    fn keeps_the_field_and_ignores_the_fields_below_it() {
        let config = Config::builder()
            .add_source(env(&[
                ("TEST_RPC_HEADERS", "x-token=a"),
                ("TEST_RPC_HEADERS__X_TOKEN", "b"),
                ("TEST_A", "1"),
                ("TEST_A__B__C", "2"),
                ("TEST_OTHER__FIELD", "c"),
            ]))
            .build()
            .unwrap();

        assert_eq!(config.get_string("rpc_headers").unwrap(), "x-token=a");
        assert_eq!(config.get_string("a").unwrap(), "1");
        assert_eq!(config.get_string("other.field").unwrap(), "c");
    }

    #[test]
    #[traced_test]
    fn warns_about_ignored_variables_without_their_values() {
        Config::builder()
            .add_source(env(&[
                ("TEST_RPC_HEADERS", "x-token=a"),
                ("TEST_RPC_HEADERS__X_TOKEN", "secret-credential"),
            ]))
            .build()
            .unwrap();

        assert!(logs_contain(
            "ignoring environment variable TEST_RPC_HEADERS__X_TOKEN because TEST_RPC_HEADERS is set"
        ));
        assert!(!logs_contain("secret-credential"));
    }

    #[test]
    fn accepts_fields_that_only_share_a_prefix() {
        let config = Config::builder()
            .add_source(env(&[("TEST_RPC", "a"), ("TEST_RPC_URL", "b")]))
            .build()
            .unwrap();

        assert_eq!(config.get_string("rpc").unwrap(), "a");
        assert_eq!(config.get_string("rpc_url").unwrap(), "b");
    }
}
