extern crate warden as iw_warden;

static ENV_MUTEX: std::sync::LazyLock<std::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(()));

mod shadow_ner_tests {
    use iw_warden::shadow_ner::*;

    #[test]
    fn test_track_a_name_initials_and_particles() {
        let ner = ShadowNer::new(vec![]);
        let text =
            "Frederick H. Collier, James W. Hoyt, Ludwig van Beethoven, and B. Young met today.";
        let matches = ner.analyze(text, text);

        let matched_strings: Vec<&str> = matches.iter().map(|m| &text[m.start..m.end]).collect();
        assert!(matched_strings.contains(&"Frederick H. Collier"));
        assert!(matched_strings.contains(&"James W. Hoyt"));
        assert!(matched_strings.contains(&"Ludwig van Beethoven"));
        assert!(matched_strings.contains(&"B. Young"));
    }

    #[test]
    fn test_track_a_honorifics() {
        let ner = ShadowNer::new(vec![]);
        let text = "Dr. Miura and Mr. Hoyt conducted surgery.";
        let matches = ner.analyze(text, text);

        let matched_strings: Vec<&str> = matches.iter().map(|m| &text[m.start..m.end]).collect();
        assert!(matched_strings.contains(&"Dr. Miura"));
        assert!(matched_strings.contains(&"Mr. Hoyt"));
    }

    #[test]
    fn test_negative_controls_and_traps() {
        let ner = ShadowNer::new(vec![]);

        // 1. Literal false friends
        let text_false = "Give Bob A Call and send Mary A Message.";
        let matches_false = ner.analyze(text_false, text_false);
        let names_false: Vec<&str> = matches_false
            .iter()
            .map(|m| &text_false[m.start..m.end])
            .collect();
        assert!(!names_false.contains(&"Bob A Call"));
        assert!(!names_false.contains(&"Mary A Message"));

        // 2. Acronym boundary trap
        let text_acronym = "The U.S. Government announced Plan A. Next, we deploy.";
        let matches_acronym = ner.analyze(text_acronym, text_acronym);
        let names_acronym: Vec<&str> = matches_acronym
            .iter()
            .map(|m| &text_acronym[m.start..m.end])
            .collect();
        assert!(!names_acronym.contains(&"S. Government"));
        assert!(!names_acronym.contains(&"A. Next"));

        // 3. Geographic multi-word cities
        let text_geo = "Refactoring high-availability New York cache.";
        let matches_geo = ner.analyze(text_geo, text_geo);
        let names_geo: Vec<&str> = matches_geo
            .iter()
            .map(|m| &text_geo[m.start..m.end])
            .collect();
        assert!(!names_geo.contains(&"New York"));
    }

    #[test]
    fn test_track_b_ambiguous_role_nouns() {
        let ner = ShadowNer::new(vec![]);

        // Patient Portal, Per Request, Engineer Team should NOT be candidates
        let text_roles = "Log into Patient Portal. As Per Request, contact Engineer Team.";
        let candidates = ner.find_ambiguous_tokens(text_roles, &[]);
        let cand_words: Vec<&str> = candidates.iter().map(|c| c.text.as_str()).collect();

        assert!(!cand_words.contains(&"Portal"));
        assert!(!cand_words.contains(&"Request"));
        assert!(!cand_words.contains(&"Team"));

        // Per Coste, Patient Hoyt SHOULD be candidates
        let text_actual = "Per Coste, delay rollout. Patient Hoyt reported symptoms.";
        let candidates_actual = ner.find_ambiguous_tokens(text_actual, &[]);
        let cand_actual: Vec<&str> = candidates_actual.iter().map(|c| c.text.as_str()).collect();

        assert!(cand_actual.contains(&"Coste"));
        assert!(cand_actual.contains(&"Hoyt"));
    }

    #[test]
    fn test_lowercase_conversational_introducers() {
        let ner = ShadowNer::new(vec![]);

        // 1. "my name is john smith and please ask miura about logs" -> both candidates extracted
        let text_cands = "my name is john smith and please ask miura about logs";
        let cands = ner.find_ambiguous_tokens(text_cands, &[]);
        let cand_words: Vec<&str> = cands.iter().map(|c| c.text.as_str()).collect();

        assert!(
            cand_words.contains(&"john smith"),
            "Expected 'john smith' in {:?}",
            cand_words
        );
        assert!(
            cand_words.contains(&"miura"),
            "Expected 'miura' in {:?}",
            cand_words
        );
        for c in &cands {
            if c.text == "john smith" || c.text == "miura" {
                assert!(c.needs_synthetic_casing);
            }
        }

        // 2. "i am ready to contact support about the patient portal" -> 0 candidates extracted (all stopwords)
        let text_stopwords = "i am ready to contact support about the patient portal";
        let cands_empty = ner.find_ambiguous_tokens(text_stopwords, &[]);
        assert!(
            cands_empty.is_empty(),
            "Expected 0 candidates for stopwords phrase, got {:?}",
            cands_empty
        );

        // 3. Track A lowercase Greek morphological defense
        let text_greek = "please contact nikolas alexandrakis for the database credentials.";
        let matches = ner.analyze(text_greek, text_greek);
        let greek_matches: Vec<&str> = matches
            .iter()
            .map(|m| &text_greek[m.start..m.end])
            .collect();
        assert!(
            greek_matches.contains(&"nikolas alexandrakis")
                || greek_matches.contains(&"alexandrakis")
        );
    }

    #[test]
    fn test_interrogative_and_lowercase_names_comprehensive_suite() {
        let ner = ShadowNer::new(vec![]);

        // 1. Interrogative Pointers: "who is / was / were / who's / tell me about"
        let interrogative_cases = vec![
            ("who is micheal jordan", "micheal jordan"),
            ("who is micheal jordan?", "micheal jordan"),
            ("who was alexander the great", "alexander"),
            ("who was alexander the great?", "alexander"),
            ("who's john doe", "john doe"),
            ("who was napoleon bonaparte", "napoleon bonaparte"),
            ("who were john lennon and paul mccartney", "john lennon"),
            ("tell me about elon musk", "elon musk"),
        ];

        for (prompt, expected_cand) in interrogative_cases {
            let cands = ner.find_ambiguous_tokens(prompt, &[]);
            let cand_texts: Vec<&str> = cands.iter().map(|c| c.text.as_str()).collect();
            assert!(
                cand_texts.contains(&expected_cand),
                "For prompt '{}', expected candidate '{}' in {:?}",
                prompt,
                expected_cand,
                cand_texts
            );
            for c in &cands {
                if c.text == expected_cand {
                    assert!(
                        c.needs_synthetic_casing,
                        "Candidate '{}' in '{}' must have needs_synthetic_casing: true",
                        expected_cand, prompt
                    );
                }
            }
        }

        // 2. Additional Conversational & Relationship Cues
        let conversational_cases = vec![
            ("my name is nikolas alexandrakis", "nikolas alexandrakis"),
            ("contact jane smith", "jane smith"),
            ("email directly to robert frost", "robert frost"),
            ("attn: linus torvalds", "linus torvalds"),
            ("me and my friend john went for coffee", "john"),
            ("me and my friend john smith went for coffee", "john smith"),
            ("my colleague alice went to the meeting", "alice"),
            ("my brother alex went home", "alex"),
        ];

        for (prompt, expected_cand) in conversational_cases {
            let cands = ner.find_ambiguous_tokens(prompt, &[]);
            let cand_texts: Vec<&str> = cands.iter().map(|c| c.text.as_str()).collect();
            assert!(
                cand_texts.contains(&expected_cand),
                "For prompt '{}', expected candidate '{}' in {:?}",
                prompt,
                expected_cand,
                cand_texts
            );
            for c in &cands {
                if c.text == expected_cand {
                    assert!(c.needs_synthetic_casing);
                }
            }
        }

        // 3. Strict Negative Controls: Stopwords, common roles & questions must NOT produce candidates
        let negative_controls = vec![
            "who is the best developer",
            "who was responsible for the delay",
            "who is online",
            "who is offline",
            "who is available",
            "who was in the meeting today",
            "who are they",
            "i am ready to contact support about the patient portal",
        ];

        for negative in negative_controls {
            let cands = ner.find_ambiguous_tokens(negative, &[]);
            assert!(
                cands.is_empty(),
                "Expected 0 candidates for negative control '{}', but got: {:?}",
                negative,
                cands
            );
        }
    }

    #[test]
    fn test_sql_and_tech_stopwords_ignored() {
        let ner = ShadowNer::new(vec![]);
        let sql = "SELECT User, Client FROM Accounts WHERE Status = 'Active'";
        let candidates = ner.find_ambiguous_tokens(sql, &[]);
        assert!(
            candidates.is_empty(),
            "Expected 0 candidates for SQL query, got {:?}",
            candidates
        );
    }
}

mod configurator_tests {
    use iw_warden::configurator::*;
    use std::env;
    use std::fs;
    use std::path::Path;

    // A helper to run tests sequentially when modifying environment variables
    fn run_with_env<F>(setup: F)
    where
        F: FnOnce(),
    {
        let _guard = match super::ENV_MUTEX.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        // Clear variables that affect `allow_fallback`
        let orig_warden = env::var("WARDEN_ENV");
        let orig_allow = env::var("ALLOW_FALLBACK");
        let orig_pepper = env::var("WARDEN_PEPPER");
        let orig_manifest = env::var("WARDEN_MANIFEST_PATH");
        let orig_key = env::var("OPENAI_API_KEY");
        let orig_tier = env::var("DEPLOYMENT_TIER");
        let orig_redis = env::var("REDIS_URL");
        let orig_db = env::var("DATABASE_URL");
        let orig_remote_audit = env::var("REMOTE_AUDIT_ENDPOINT");

        env::remove_var("WARDEN_ENV");
        env::set_var("ALLOW_FALLBACK", "false");
        env::remove_var("WARDEN_PEPPER");
        env::remove_var("WARDEN_MANIFEST_PATH");
        env::remove_var("OPENAI_API_KEY");
        env::remove_var("DEPLOYMENT_TIER");
        env::remove_var("REDIS_URL");
        env::remove_var("DATABASE_URL");
        env::remove_var("REMOTE_AUDIT_ENDPOINT");

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(setup));

        // Restore
        if let Ok(val) = orig_warden {
            env::set_var("WARDEN_ENV", val);
        } else {
            env::remove_var("WARDEN_ENV");
        }
        if let Ok(val) = orig_allow {
            env::set_var("ALLOW_FALLBACK", val);
        } else {
            env::remove_var("ALLOW_FALLBACK");
        }
        if let Ok(val) = orig_pepper {
            env::set_var("WARDEN_PEPPER", val);
        } else {
            env::remove_var("WARDEN_PEPPER");
        }
        if let Ok(val) = orig_manifest {
            env::set_var("WARDEN_MANIFEST_PATH", val);
        } else {
            env::remove_var("WARDEN_MANIFEST_PATH");
        }
        if let Ok(val) = orig_key {
            env::set_var("OPENAI_API_KEY", val);
        } else {
            env::remove_var("OPENAI_API_KEY");
        }
        if let Ok(val) = orig_tier {
            env::set_var("DEPLOYMENT_TIER", val);
        } else {
            env::remove_var("DEPLOYMENT_TIER");
        }
        if let Ok(val) = orig_redis {
            env::set_var("REDIS_URL", val);
        } else {
            env::remove_var("REDIS_URL");
        }
        if let Ok(val) = orig_db {
            env::set_var("DATABASE_URL", val);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Ok(val) = orig_remote_audit {
            env::set_var("REMOTE_AUDIT_ENDPOINT", val);
        } else {
            env::remove_var("REMOTE_AUDIT_ENDPOINT");
        }

        if let Err(e) = res {
            std::panic::resume_unwind(e);
        }
    }

    #[test]
    fn test_strict_mode_missing_config_yaml() {
        run_with_env(|| {
            env::set_var("ALLOW_FALLBACK", "false");
            env::set_var(
                "WARDEN_PEPPER",
                "this-is-a-valid-32-byte-test-pepper-string!",
            );

            let res =
                GlobalConfig::resolve_with_path(Some(Path::new("non_existent_path_config.yaml")));
            assert!(
                res.is_err(),
                "Must reject when config/config.yaml is missing in strict mode"
            );
            assert!(res.unwrap_err().to_string().contains("is missing"));
        });
    }

    #[test]
    fn test_strict_mode_pepper_too_short() {
        run_with_env(|| {
            let temp_dir = tempfile::tempdir().unwrap();
            let config_yaml = temp_dir.path().join("config.yaml");
            let manifest_yaml = temp_dir.path().join("manifest.yaml");
            let rules_dir = temp_dir.path().join("rules");

            fs::create_dir(&rules_dir).unwrap();
            fs::write(&config_yaml, "warden_mode: test\nallow_fallback: false\n").unwrap();
            fs::write(
                &manifest_yaml,
                format!(
                    "rules_dir: \"{}\"\nrule_categories: []",
                    rules_dir.display()
                ),
            )
            .unwrap();

            env::set_var("ALLOW_FALLBACK", "false");
            env::set_var("WARDEN_MANIFEST_PATH", manifest_yaml.to_str().unwrap());

            // Pepper < 32 bytes
            env::set_var("WARDEN_PEPPER", "short_pepper");
            let res = GlobalConfig::resolve_with_path(Some(&config_yaml));
            assert!(res.is_err(), "Must reject pepper < 32 bytes in strict mode");
            assert!(res.unwrap_err().to_string().contains("at least 32 bytes"));

            // Pepper >= 32 bytes
            env::set_var("WARDEN_PEPPER", "12345678901234567890123456789012");
            let res_ok = GlobalConfig::resolve_with_path(Some(&config_yaml));
            assert!(
                res_ok.is_ok(),
                "Must accept pepper >= 32 bytes: {:?}",
                res_ok.err()
            );
        });
    }

    #[test]
    fn test_strict_mode_missing_manifest() {
        run_with_env(|| {
            let temp_dir = tempfile::tempdir().unwrap();
            let config_yaml = temp_dir.path().join("config.yaml");
            fs::write(&config_yaml, "warden_mode: test\nallow_fallback: false\n").unwrap();

            env::set_var("ALLOW_FALLBACK", "false");
            env::set_var("WARDEN_PEPPER", "12345678901234567890123456789012");
            env::set_var("WARDEN_MANIFEST_PATH", "non_existent_manifest.yaml");

            let res = GlobalConfig::resolve_with_path(Some(&config_yaml));
            assert!(
                res.is_err(),
                "Must reject missing manifest file in strict mode"
            );
            assert!(res.unwrap_err().to_string().contains("manifest file"));
        });
    }

    #[test]
    fn test_memory_safe_openai_api_key() {
        run_with_env(|| {
            let temp_dir = tempfile::tempdir().unwrap();
            let config_yaml = temp_dir.path().join("config.yaml");
            fs::write(&config_yaml, "warden_mode: hybrid\nallow_fallback: true\n").unwrap();

            env::set_var("ALLOW_FALLBACK", "true");
            env::set_var("OPENAI_API_KEY", "sk-proj-test-secret-key-12345");
            env::set_var("WARDEN_PEPPER", "12345678901234567890123456789012");

            let config = GlobalConfig::resolve_with_path(Some(&config_yaml)).unwrap();

            use secrecy::ExposeSecret;
            assert_eq!(
                config.openai_api_key.expose_secret(),
                "sk-proj-test-secret-key-12345"
            );
        });
    }

    #[test]
    fn test_deployment_tier_standalone_default() {
        run_with_env(|| {
            let temp_dir = tempfile::tempdir().unwrap();
            let config_yaml = temp_dir.path().join("config.yaml");
            fs::write(&config_yaml, "warden_mode: hybrid\nallow_fallback: true\n").unwrap();

            env::set_var("ALLOW_FALLBACK", "true");
            env::set_var("WARDEN_PEPPER", "12345678901234567890123456789012");

            // 1. Unset DEPLOYMENT_TIER defaults to "standalone"
            env::remove_var("DEPLOYMENT_TIER");
            let config = GlobalConfig::resolve_with_path(Some(&config_yaml))
                .expect("Default config should resolve");
            assert_eq!(config.deployment_tier, "standalone");

            // 2. Explicit "standalone" resolves cleanly without Redis or Database URLs
            env::set_var("DEPLOYMENT_TIER", "standalone");
            let config_explicit = GlobalConfig::resolve_with_path(Some(&config_yaml))
                .expect("Explicit standalone tier should resolve");
            assert_eq!(config_explicit.deployment_tier, "standalone");
        });
    }

    #[test]
    fn test_deployment_tier_enterprise_ha_requires_redis_and_durable_audit() {
        run_with_env(|| {
            let temp_dir = tempfile::tempdir().unwrap();
            let config_yaml = temp_dir.path().join("config.yaml");
            fs::write(&config_yaml, "warden_mode: hybrid\nallow_fallback: true\n").unwrap();

            env::set_var("ALLOW_FALLBACK", "true");
            env::set_var("WARDEN_PEPPER", "12345678901234567890123456789012");
            env::set_var("DEPLOYMENT_TIER", "enterprise_ha");

            // 1. Missing REDIS_URL -> must fail
            env::remove_var("REDIS_URL");
            env::remove_var("DATABASE_URL");
            env::remove_var("REMOTE_AUDIT_ENDPOINT");
            let res_no_redis = GlobalConfig::resolve_with_path(Some(&config_yaml));
            assert!(
                res_no_redis.is_err(),
                "Enterprise HA must require REDIS_URL"
            );
            assert!(
                res_no_redis.unwrap_err().to_string().contains("REDIS_URL"),
                "Error message must specify REDIS_URL requirement"
            );

            // 2. Invalid REDIS_URL schema (e.g. http://) -> must fail
            env::set_var("REDIS_URL", "http://127.0.0.1:6379");
            let res_bad_redis = GlobalConfig::resolve_with_path(Some(&config_yaml));
            assert!(
                res_bad_redis.is_err(),
                "Enterprise HA must reject non-redis schema"
            );
            assert!(res_bad_redis.unwrap_err().to_string().contains("REDIS_URL"));

            // 3. Valid REDIS_URL, but missing both DATABASE_URL and REMOTE_AUDIT_ENDPOINT -> must fail
            env::set_var("REDIS_URL", "redis://127.0.0.1:6379");
            env::remove_var("DATABASE_URL");
            env::remove_var("REMOTE_AUDIT_ENDPOINT");
            let res_no_durable = GlobalConfig::resolve_with_path(Some(&config_yaml));
            assert!(
                res_no_durable.is_err(),
                "Enterprise HA must require durable audit destination"
            );
            let err_msg = res_no_durable.unwrap_err().to_string();
            assert!(
                err_msg.contains("DATABASE_URL") || err_msg.contains("REMOTE_AUDIT_ENDPOINT"),
                "Expected mention of durable audit requirement, got: {}",
                err_msg
            );

            // 4. Invalid DATABASE_URL protocol (e.g. mysql://) -> must fail
            env::set_var("DATABASE_URL", "mysql://root:secret@localhost:3306/warden");
            let res_bad_db = GlobalConfig::resolve_with_path(Some(&config_yaml));
            assert!(
                res_bad_db.is_err(),
                "Enterprise HA must reject non-PostgreSQL DATABASE_URL"
            );
            assert!(res_bad_db.unwrap_err().to_string().contains("PostgreSQL"));

            // 5. Valid REDIS_URL with valid PostgreSQL DATABASE_URL -> succeeds
            env::set_var(
                "DATABASE_URL",
                "postgresql://user:pass@127.0.0.1:5432/ironwarden",
            );
            let res_ok_pg = GlobalConfig::resolve_with_path(Some(&config_yaml));
            assert!(
                res_ok_pg.is_ok(),
                "Enterprise HA with valid Redis and Postgres must resolve: {:?}",
                res_ok_pg.err()
            );
            assert_eq!(res_ok_pg.unwrap().deployment_tier, "enterprise_ha");

            // 6. Valid REDIS_URL with REMOTE_AUDIT_ENDPOINT (no DATABASE_URL) -> succeeds
            env::remove_var("DATABASE_URL");
            env::set_var(
                "REMOTE_AUDIT_ENDPOINT",
                "https://siem.corp.internal/v1/audit",
            );
            let res_ok_siem = GlobalConfig::resolve_with_path(Some(&config_yaml));
            assert!(
                res_ok_siem.is_ok(),
                "Enterprise HA with valid Redis and REMOTE_AUDIT_ENDPOINT must resolve: {:?}",
                res_ok_siem.err()
            );
            assert_eq!(res_ok_siem.unwrap().deployment_tier, "enterprise_ha");
        });
    }

    #[test]
    fn test_deployment_tier_invalid_rejected() {
        run_with_env(|| {
            let temp_dir = tempfile::tempdir().unwrap();
            let config_yaml = temp_dir.path().join("config.yaml");
            fs::write(&config_yaml, "warden_mode: hybrid\nallow_fallback: true\n").unwrap();

            env::set_var("ALLOW_FALLBACK", "true");
            env::set_var("WARDEN_PEPPER", "12345678901234567890123456789012");

            for invalid_tier in &["kubernetes", "serverless", "multi_cloud", "unknown", "123"] {
                env::set_var("DEPLOYMENT_TIER", invalid_tier);
                let res = GlobalConfig::resolve_with_path(Some(&config_yaml));
                assert!(
                    res.is_err(),
                    "Invalid deployment tier '{}' must be rejected",
                    invalid_tier
                );
                let err_msg = res.unwrap_err().to_string();
                assert!(
                    err_msg.contains("Invalid deployment_tier"),
                    "Error message must specify Invalid deployment_tier, got: {}",
                    err_msg
                );
            }
        });
    }

    #[test]
    fn test_env_allow_fallback_false_overrides_config_yaml_true() {
        use std::io::Write;
        use tempfile::{NamedTempFile, TempDir};

        run_with_env(|| {
            let temp_dir = TempDir::new().unwrap();
            let rules_dir = temp_dir.path().join("rules");
            fs::create_dir_all(&rules_dir).unwrap();

            let manifest_path = temp_dir.path().join("manifest.yaml");
            fs::write(
                &manifest_path,
                format!(
                    "version: \"1.0\"\nrules_dir: \"{}\"\n",
                    rules_dir.to_string_lossy().replace('\\', "/")
                ),
            )
            .unwrap();

            let mut cfg_file = NamedTempFile::new().unwrap();
            writeln!(
                cfg_file,
                "allow_fallback: true\nwarden_manifest_path: \"{}\"",
                manifest_path.to_string_lossy().replace('\\', "/")
            )
            .unwrap();

            env::set_var("ALLOW_FALLBACK", "false");
            env::set_var("WARDEN_ENV", "test");
            env::remove_var("WARDEN_PEPPER");

            // Strict mode overridden via ALLOW_FALLBACK=false must refuse ephemeral pepper generation
            let err = GlobalConfig::resolve_with_path(Some(cfg_file.path())).unwrap_err();
            assert!(
                err.to_string().contains("WARDEN_PEPPER"),
                "Expected fail-closed WARDEN_PEPPER error when ALLOW_FALLBACK=false overrides allow_fallback: true, got: {}",
                err
            );

            // Even with a valid pepper, resolved config must carry allow_fallback == false
            env::set_var(
                "WARDEN_PEPPER",
                "0123456789abcdef0123456789abcdef0123456789abcdef",
            );
            let cfg = GlobalConfig::resolve_with_path(Some(cfg_file.path())).unwrap();
            assert!(
                !cfg.allow_fallback,
                "ALLOW_FALLBACK=false must override config.yaml allow_fallback: true"
            );

            env::remove_var("ALLOW_FALLBACK");
            env::remove_var("WARDEN_ENV");
            env::remove_var("WARDEN_PEPPER");
        });
    }

    #[test]
    fn test_invalid_allow_fallback_value_rejected() {
        run_with_env(|| {
            for bad in ["yes", "1", "0", "tru"] {
                env::set_var("ALLOW_FALLBACK", bad);
                let err = GlobalConfig::resolve_with_path(Some(Path::new(
                    "non_existent_path_config.yaml",
                )))
                .unwrap_err();
                assert!(
                    err.to_string().contains("Invalid ALLOW_FALLBACK"),
                    "Expected Invalid ALLOW_FALLBACK error for '{}', got: {}",
                    bad,
                    err
                );
            }

            // Whitespace-only ALLOW_FALLBACK behaves as unset (strict when WARDEN_ENV unset)
            env::set_var("ALLOW_FALLBACK", "   ");
            let err_ws =
                GlobalConfig::resolve_with_path(Some(Path::new("non_existent_path_config.yaml")))
                    .unwrap_err();
            assert!(
                err_ws.to_string().contains("Strict mode violation"),
                "Expected Strict mode violation for whitespace ALLOW_FALLBACK, got: {}",
                err_ws
            );
        });
    }

    #[test]
    fn test_shipped_config_yaml_and_model_env_precedence() {
        run_with_env(|| {
            let extra_vars = [
                "WARDEN_MODE",
                "OPENAI_BASE_URL",
                "UPSTREAM_LLM",
                "UPSTREAM_OPENAI_URL",
                "OPENAI_MODEL",
                "WARDEN_LLM_MODEL",
                "AUDIT_DB_PATH",
                "KNOWLEDGE_PATH",
                "BRIDGE_PORT",
                "PORT",
            ];
            let saved: Vec<(&str, Option<String>)> = extra_vars
                .iter()
                .map(|&k| {
                    let v = env::var(k).ok();
                    env::remove_var(k);
                    (k, v)
                })
                .collect();

            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
                let config_yaml = repo_root.join("config/config.yaml");
                let manifest_yaml = repo_root.join("config/manifest.yaml");
                let rules_dir = repo_root.join("config/rules");
                assert!(config_yaml.exists(), "Expected shipped {:?}", config_yaml);

                env::set_var("ALLOW_FALLBACK", "true");
                env::set_var("WARDEN_MANIFEST_PATH", manifest_yaml.to_str().unwrap());
                // Ensure strict checks pass too
                let cfg = GlobalConfig::resolve_with_path(Some(&config_yaml)).unwrap();
                assert_eq!(cfg.bridge_port, "8080");
                assert_eq!(cfg.openai_model, "gpt-4");
                assert!(rules_dir.exists());

                // Check shipped config directly without WARDEN_MANIFEST_PATH override
                env::remove_var("WARDEN_MANIFEST_PATH");
                let cfg_raw = GlobalConfig::resolve_with_path(Some(&config_yaml)).unwrap();
                assert_eq!(cfg_raw.warden_manifest_path, "config/manifest.yaml");
                assert_eq!(cfg_raw.bridge_port, "8080");
                assert_eq!(cfg_raw.openai_model, "gpt-4");

                // Check model override precedence: OPENAI_MODEL > WARDEN_LLM_MODEL
                env::set_var("WARDEN_LLM_MODEL", "llama3.2:latest");
                let cfg_fallback_model =
                    GlobalConfig::resolve_with_path(Some(&config_yaml)).unwrap();
                assert_eq!(cfg_fallback_model.openai_model, "llama3.2:latest");

                env::set_var("OPENAI_MODEL", "google/gemma-4-12b-qat");
                let cfg_primary_model =
                    GlobalConfig::resolve_with_path(Some(&config_yaml)).unwrap();
                assert_eq!(cfg_primary_model.openai_model, "google/gemma-4-12b-qat");
            }));

            for (k, v) in saved {
                match v {
                    Some(val) => env::set_var(k, val),
                    None => env::remove_var(k),
                }
            }
            if let Err(e) = res {
                std::panic::resume_unwind(e);
            }
        });
    }
}

mod ai_tests {
    use iw_warden::ai::*;
    use std::env;
    use std::path::Path;
    use std::sync::Arc;

    #[test]
    fn test_hybrid_ner_honors_warden_model_path_env() {
        let _guard = match super::ENV_MUTEX.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let orig_model = env::var("WARDEN_MODEL_PATH");
        let orig_mode = env::var("WARDEN_NER_MODE");
        let orig_disable = env::var("WARDEN_DISABLE_ONNX");
        let orig_env = env::var("WARDEN_ENV");

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            env::set_var("WARDEN_NER_MODE", "require_hybrid");
            env::remove_var("WARDEN_DISABLE_ONNX");
            env::remove_var("WARDEN_ENV");

            let custom_dir = "/tmp/iw_custom_nonexistent_model_dir_test";
            env::set_var("WARDEN_MODEL_PATH", custom_dir);
            let err_dir = HybridNer::new(0.85).expect_err(
                "RequireHybrid with nonexistent custom dir must error instead of falling back to data/models",
            );
            assert!(
                err_dir.contains(custom_dir),
                "Expected error referencing WARDEN_MODEL_PATH dir '{}', got: {}",
                custom_dir,
                err_dir
            );

            let custom_onnx = "/tmp/iw_custom_nonexistent_model/custom_model.onnx";
            env::set_var("WARDEN_MODEL_PATH", custom_onnx);
            let err_file = HybridNer::new(0.85)
                .expect_err("RequireHybrid with nonexistent custom .onnx file must error");
            assert!(
                err_file.contains(custom_onnx),
                "Expected error referencing WARDEN_MODEL_PATH file '{}', got: {}",
                custom_onnx,
                err_file
            );
        }));

        if let Ok(v) = orig_model {
            env::set_var("WARDEN_MODEL_PATH", v);
        } else {
            env::remove_var("WARDEN_MODEL_PATH");
        }
        if let Ok(v) = orig_mode {
            env::set_var("WARDEN_NER_MODE", v);
        } else {
            env::remove_var("WARDEN_NER_MODE");
        }
        if let Ok(v) = orig_disable {
            env::set_var("WARDEN_DISABLE_ONNX", v);
        } else {
            env::remove_var("WARDEN_DISABLE_ONNX");
        }
        if let Ok(v) = orig_env {
            env::set_var("WARDEN_ENV", v);
        } else {
            env::remove_var("WARDEN_ENV");
        }

        if let Err(e) = res {
            std::panic::resume_unwind(e);
        }
    }

    #[ignore = "ORT rc.12 global allocator races Tokio multi-thread shutdown (teardown SIGSEGV); concurrency logic covered by pool integration via engine tests"]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_ai_pool_concurrent_access() {
        // This test ensures the HybridNerPool can be accessed concurrently without deadlocks
        // We'll initialize a pool with 2 instances and spawn 10 concurrent requests.
        // Note: In an environment without ONNX models, this will fall back to NerBackend::None,
        // which still tests the concurrency logic of the pool itself (channel send/recv).
        let pool = Arc::new(HybridNerPool::new(0.85, 2).unwrap());

        let mut handles = vec![];
        for i in 0..10 {
            let pool_clone = pool.clone();
            handles.push(tokio::spawn(async move {
                // Try to acquire an instance
                if let Some(instance) = pool_clone.get().await {
                    // Simulate work
                    let _ = instance.analyze(&format!("Test input {}", i));
                    // Yield to simulate async delay
                    tokio::task::yield_now().await;
                    // Release instance back to pool
                    pool_clone.release(instance);
                    true
                } else {
                    false
                }
            }));
        }

        let mut success_count = 0;
        for handle in handles {
            if handle.await.unwrap_or(false) {
                success_count += 1;
            }
        }

        // Since we are running concurrently, some might timeout (25ms) if the CI is slow,
        // but we expect at least SOME successes, and crucially: NO deadlocks or panics.
        assert!(
            success_count > 0,
            "Expected at least one successful pool acquisition"
        );
    }

    #[test]
    #[ignore = "requires dedicated ONNX runtime container environment"]
    fn test_onnx_model_load_direct() {
        let model_path = if Path::new("data/models/distilbert-ner/model_quantized.onnx").exists() {
            Path::new("data/models/distilbert-ner/model_quantized.onnx")
        } else {
            Path::new("../data/models/distilbert-ner/model_quantized.onnx")
        };
        let tokenizer_path = if Path::new("data/models/distilbert-ner/tokenizer.json").exists() {
            Path::new("data/models/distilbert-ner/tokenizer.json")
        } else {
            Path::new("../data/models/distilbert-ner/tokenizer.json")
        };
        println!("Testing direct ONNX model load from {:?}...", model_path);
        assert!(model_path.exists(), "Model file must exist");
        assert!(tokenizer_path.exists(), "Tokenizer file must exist");
        let res = OnnxNer::new(model_path, tokenizer_path, 0.85);
        match res {
            Ok(ner) => {
                println!("Model loaded successfully!");
                let entities = ner.predict("John Doe works at Apple in London");
                println!("Predicted {} entities", entities.len());
                assert!(!entities.is_empty(), "Expected entities detected");
            }
            Err(e) => {
                panic!("Direct ONNX load failed: {}", e);
            }
        }
    }

    #[test]
    fn test_ner_mode_heuristic_effective_backend() {
        let dummy_model = Path::new("non_existent/model.onnx");
        let dummy_tok = Path::new("non_existent/tokenizer.json");
        let ner = HybridNer::new_with_paths(0.85, NerMode::Heuristic, dummy_model, dummy_tok)
            .expect("Heuristic mode must succeed");
        assert_eq!(ner.requested_mode(), "heuristic");
        assert_eq!(ner.effective_backend(), "heuristic");
    }

    #[test]
    fn test_ner_mode_hybrid_fallback_on_missing_model() {
        let dummy_model = Path::new("non_existent/model.onnx");
        let dummy_tok = Path::new("non_existent/tokenizer.json");
        let ner = HybridNer::new_with_paths(0.85, NerMode::Hybrid, dummy_model, dummy_tok)
            .expect("Hybrid mode with missing model should fall back to heuristic");
        assert_eq!(ner.requested_mode(), "hybrid");
        assert_eq!(ner.effective_backend(), "heuristic");
    }

    #[test]
    fn test_ner_mode_require_hybrid_err_on_missing_model() {
        let dummy_model = Path::new("non_existent/model.onnx");
        let dummy_tok = Path::new("non_existent/tokenizer.json");
        let res = HybridNer::new_with_paths(0.85, NerMode::RequireHybrid, dummy_model, dummy_tok);
        assert!(
            res.is_err(),
            "RequireHybrid mode must error when model files are missing"
        );
        let err_msg = res.unwrap_err();
        assert!(err_msg.contains("required by WARDEN_NER_MODE=require_hybrid"));
    }
}

mod normalize_tests {
    use iw_warden::normalize::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn fuzz_normalization_offset_consistency(s in "\\PC*") {
            Normalizer::with_normalized(&s, |res| {
                // 1. Boundary check: Every normalized byte must map back to a valid original byte index
                for i in 0..res.normalized_ascii.len() {
                    let orig_idx = res.ascii_to_original.get_original_offset(i);
                    prop_assert!(orig_idx < s.len() || (s.is_empty() && orig_idx == 0));
                }

                // 2. Transformation check: The output must be pure ASCII (enforced by any_ascii)
                prop_assert!(res.normalized_ascii.is_ascii());

                // 3. Invisible character check: Output should not contain ZWSP etc.
                for c in res.normalized_ascii.chars() {
                    prop_assert!(!Normalizer::is_invisible(c));
                }
                Ok(())
            })?;
        }
    }

    #[test]
    fn test_specific_edge_cases() {
        let input = "A\u{200B}B"; // Invisible ZWSP (3 bytes: E2 80 8B)
        Normalizer::with_normalized(input, |res| {
            assert_eq!(res.normalized_ascii, "AB");
            assert_eq!(res.ascii_to_original.get_original_offset(0), 0); // A
            assert_eq!(res.ascii_to_original.get_original_offset(1), 4); // B (skips 3-byte ZWSP at indices 1,2,3)
        });
    }

    #[test]
    fn test_whitespace_control_characters_preserved() {
        let input = "User Name:\nAlice\tBob\r\nEmail:\talice@example.com";
        Normalizer::with_normalized(input, |res| {
            assert!(res.normalized_unicode.contains('\n'));
            assert!(res.normalized_unicode.contains('\t'));
            assert!(res.normalized_unicode.contains('\r'));
            assert_eq!(res.normalized_unicode, input);
        });
    }
}

mod config_tests {
    use iw_warden::config::WardenConfig;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_invalid_yaml_fails_gracefully() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "rules: [ invalid yaml \n - ").unwrap();

        let result = WardenConfig::from_file(file.path());
        assert!(result.is_err());
        if let Err(iw_core::SovereignError::ConfigError(msg)) = result {
            assert!(msg.contains("YAML Error"));
        } else {
            panic!("Expected ConfigError");
        }
    }

    #[test]
    fn test_valid_yaml_parses() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            "
rules:
  - id: test_rule
    pattern: 'test'
    type: Dictionary
    action: Redact
ai_enabled: true
ai_confidence_threshold: 0.95
        "
        )
        .unwrap();

        let config = WardenConfig::from_file(file.path()).unwrap();
        assert_eq!(config.rules.len(), 1);
        assert_eq!(config.rules[0].id, "test_rule");
        assert!(config.ai_enabled);
        assert_eq!(config.ai_confidence_threshold, 0.95);
    }
}

mod vision_tests {
    use iw_core::{EnforcementAction, PiiCategory, VisionShield};
    use iw_warden::vision::VisionWarden;

    #[tokio::test]
    async fn test_vision_warden_fails_closed_zeroing_image_bytes() {
        let warden = VisionWarden;
        let sample_png = b"\x89PNG\r\n\x1a\nSENSITIVE_SCREENSHOT_BYTES";

        let (redacted, report) = warden
            .sanitize_image(sample_png, None)
            .await
            .expect("VisionWarden stub should succeed with fail-closed zeroed buffer");

        assert_eq!(redacted.len(), sample_png.len());
        assert!(
            redacted.iter().all(|&b| b == 0),
            "VisionWarden must zero out all image bytes in fail-closed stub mode"
        );
        assert!(report.is_blocked);
        assert_eq!(report.sanitized_text, "[VISION_REDACTED_STUB]");
        assert_eq!(report.redactions.len(), 1);
        assert_eq!(report.redactions[0].rule_id, "VIS-001");
        assert!(matches!(
            report.redactions[0].action,
            EnforcementAction::Block
        ));
        assert!(matches!(report.redactions[0].category, PiiCategory::Other));
        assert_eq!(report.redactions[0].length, sample_png.len());
    }
}

mod portability_tests {
    use std::sync::{Mutex, OnceLock};

    fn env_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    struct EnvGuard {
        key: &'static str,
        prev: Option<String>,
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn test_ort_candidate_paths_priority_and_exe_dir() {
        let _lock = env_lock().lock().unwrap_or_else(|e| e.into_inner());
        let _guard = EnvGuard {
            key: "ORT_DYLIB_PATH",
            prev: std::env::var("ORT_DYLIB_PATH").ok(),
        };

        let explicit = "/custom/path/to/ort_override.so";
        std::env::set_var("ORT_DYLIB_PATH", explicit);

        let candidates = warden::ai::ort_candidate_paths();
        assert_eq!(
            candidates.first().map(String::as_str),
            Some(explicit),
            "ORT_DYLIB_PATH must be searched first"
        );

        let exe_dir = std::env::current_exe()
            .expect("current_exe should resolve")
            .parent()
            .expect("current_exe should have parent")
            .to_path_buf();
        let expected_exe_lib = exe_dir
            .join(warden::ai::ort_library_filename())
            .to_string_lossy()
            .into_owned();
        assert!(
            candidates.contains(&expected_exe_lib),
            "candidates must include sibling path {expected_exe_lib}"
        );
    }

    #[test]
    fn test_ocr_capabilities_probe_runs_cleanly() {
        let caps = worker::ocr_capabilities();
        // Ensure serialization works and types are well-formed regardless of host tools.
        let json = serde_json::to_value(caps).expect("OcrCapabilities must serialize");
        assert!(json
            .get("tesseract_available")
            .and_then(|v| v.as_bool())
            .is_some());
        assert!(json
            .get("pdftoppm_available")
            .and_then(|v| v.as_bool())
            .is_some());
    }
}
