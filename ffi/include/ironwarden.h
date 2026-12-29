// Copyright (c) 2026 IronWarden Maintainers.
// SPDX-License-Identifier: MIT

#ifndef IRONWARDEN_H_
#define IRONWARDEN_H_

#ifdef __cplusplus
extern "C" {
#endif

char *iw_version(void);
char *iw_start_shield(const char *config_json);
char *iw_stop_shield(void);
char *iw_shield_status(void);
char *iw_scrub_text(const char *text, const char *session_id);
char *iw_restore_text(const char *text, const char *session_id);
char *iw_set_preset(const char *preset_id);
char *iw_verify_audit(void);
char *iw_apply_managed_policy(const char *policy_json);
char *iw_clear_managed_policy(void);
void iw_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif // IRONWARDEN_H_
