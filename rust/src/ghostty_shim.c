// Thin C shim compiled against GhosttyKit's exact ghostty.h so Rust never
// has to mirror large C unions (ghostty_action_s, ghostty_surface_config_s).

#include "ghostty.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef void (*pcoip_wakeup_fn)(void);
typedef void (*pcoip_title_fn)(const char* title);
typedef void (*pcoip_notify_fn)(const char* title, const char* body);
typedef void (*pcoip_clipboard_write_fn)(const char* text, size_t len);
typedef char* (*pcoip_clipboard_read_fn)(size_t* out_len);
typedef void (*pcoip_clipboard_free_fn)(char* ptr);
typedef void (*pcoip_close_fn)(void);

typedef struct {
    pcoip_wakeup_fn wakeup;
    pcoip_title_fn title;
    pcoip_notify_fn notify;
    pcoip_clipboard_write_fn clipboard_write;
    pcoip_clipboard_read_fn clipboard_read;
    pcoip_clipboard_free_fn clipboard_free;
    pcoip_close_fn close_surface;
} pcoip_ghostty_callbacks_s;

static pcoip_ghostty_callbacks_s g_cb = {0};
static ghostty_surface_t g_active_surface = NULL;

static void shim_wakeup_cb(void* userdata) {
    (void)userdata;
    if (g_cb.wakeup) g_cb.wakeup();
}

static bool shim_action_cb(ghostty_app_t app, ghostty_target_s target, ghostty_action_s action) {
    (void)app;
    (void)target;
    switch (action.tag) {
        case GHOSTTY_ACTION_SET_TITLE:
            if (g_cb.title && action.action.set_title.title) {
                g_cb.title(action.action.set_title.title);
            }
            return true;
        case GHOSTTY_ACTION_DESKTOP_NOTIFICATION:
            if (g_cb.notify) {
                g_cb.notify(
                    action.action.desktop_notification.title,
                    action.action.desktop_notification.body
                );
            }
            return true;
        case GHOSTTY_ACTION_RING_BELL:
            if (g_cb.notify) {
                g_cb.notify("Claude CLI", "Needs your attention");
            }
            return true;
        case GHOSTTY_ACTION_RENDER:
            return true;
        default:
            return false;
    }
}

static ghostty_clipboard_read_result_e shim_read_clipboard_cb(
    void* userdata,
    ghostty_clipboard_e loc,
    void* state,
    const char* const* mimes,
    size_t mimes_len,
    bool list
) {
    (void)loc;
    (void)mimes;
    (void)mimes_len;
    (void)list;
    ghostty_surface_t surface = userdata ? (ghostty_surface_t)userdata : g_active_surface;
    if (!surface || !g_cb.clipboard_read) {
        return GHOSTTY_CLIPBOARD_READ_UNAVAILABLE;
    }
    size_t len = 0;
    char* text = g_cb.clipboard_read(&len);
    if (!text) {
        return GHOSTTY_CLIPBOARD_READ_UNAVAILABLE;
    }
    ghostty_clipboard_content_s content = {
        .mime = "text/plain",
        .data = text,
        .len = len,
    };
    const char* avail[] = { "text/plain" };
    ghostty_clipboard_complete_s complete = {
        .contents = &content,
        .contents_len = 1,
        .available = avail,
        .available_len = 1,
        .confirmed = true,
        .remember = false,
    };
    ghostty_surface_complete_clipboard_request(surface, &complete, state);
    if (g_cb.clipboard_free) g_cb.clipboard_free(text);
    return GHOSTTY_CLIPBOARD_READ_STARTED;
}

static void shim_confirm_read_clipboard_cb(
    void* userdata,
    const ghostty_clipboard_confirm_s* confirm,
    void* state,
    ghostty_clipboard_request_e request
) {
    (void)request;
    ghostty_surface_t surface = userdata ? (ghostty_surface_t)userdata : g_active_surface;
    if (!surface || !confirm) return;
    ghostty_clipboard_complete_s complete = {
        .contents = confirm->contents,
        .contents_len = confirm->contents_len,
        .available = confirm->available,
        .available_len = confirm->available_len,
        .confirmed = true,
        .remember = false,
    };
    ghostty_surface_complete_clipboard_request(surface, &complete, state);
}

static void shim_write_clipboard_cb(
    void* userdata,
    ghostty_clipboard_e loc,
    const ghostty_clipboard_content_s* contents,
    size_t len,
    bool confirm
) {
    (void)userdata;
    (void)loc;
    (void)confirm;
    if (!g_cb.clipboard_write || !contents) return;
    for (size_t i = 0; i < len; i++) {
        if (contents[i].data && contents[i].len > 0) {
            g_cb.clipboard_write(contents[i].data, contents[i].len);
            return;
        }
    }
}

static void shim_close_surface_cb(void* userdata, bool process_alive) {
    (void)userdata;
    (void)process_alive;
    if (g_cb.close_surface) g_cb.close_surface();
}

ghostty_app_t pcoip_ghostty_create_app(
    const char* extra_config_path,
    const pcoip_ghostty_callbacks_s* cb
) {
    if (cb) g_cb = *cb;
    if (ghostty_init(0, NULL) != GHOSTTY_SUCCESS) {
        return NULL;
    }
    ghostty_config_t cfg = ghostty_config_new();
    if (!cfg) return NULL;
    ghostty_config_load_default_files(cfg);
    if (extra_config_path && extra_config_path[0] != '\0') {
        ghostty_config_load_file(cfg, extra_config_path);
    }
    ghostty_config_finalize(cfg);

    ghostty_runtime_config_s runtime = {
        .userdata = NULL,
        .supports_selection_clipboard = false,
        .wakeup_cb = shim_wakeup_cb,
        .action_cb = shim_action_cb,
        .read_clipboard_cb = shim_read_clipboard_cb,
        .confirm_read_clipboard_cb = shim_confirm_read_clipboard_cb,
        .write_clipboard_cb = shim_write_clipboard_cb,
        .close_surface_cb = shim_close_surface_cb,
    };
    ghostty_app_t app = ghostty_app_new(&runtime, cfg);
    ghostty_config_free(cfg);
    if (app) {
        ghostty_app_set_color_scheme(app, GHOSTTY_COLOR_SCHEME_DARK);
    }
    return app;
}

void pcoip_ghostty_free_app(ghostty_app_t app) {
    if (app) ghostty_app_free(app);
}

void pcoip_ghostty_app_tick(ghostty_app_t app) {
    if (app) ghostty_app_tick(app);
}

void pcoip_ghostty_app_set_focus(ghostty_app_t app, bool focused) {
    if (app) ghostty_app_set_focus(app, focused);
}

ghostty_surface_t pcoip_ghostty_surface_new(
    ghostty_app_t app,
    void* nsview,
    double scale_factor,
    const char* working_dir,
    const char* command
) {
    if (!app || !nsview) return NULL;
    ghostty_surface_config_s cfg = ghostty_surface_config_new();
    cfg.platform_tag = GHOSTTY_PLATFORM_MACOS;
    cfg.platform.macos.nsview = nsview;
    cfg.scale_factor = scale_factor > 0.0 ? scale_factor : 2.0;
    cfg.font_size = 0.0f; // use config default
    cfg.working_directory = working_dir;
    cfg.command = command;
    cfg.wait_after_command = false;
    cfg.context = GHOSTTY_SURFACE_CONTEXT_SPLIT;

    // Pass surface pointer as its own userdata via post-creation? No, libghostty
    // stores cfg.userdata before returning; we set it to NULL and store surface
    // in a static slot for single-drawer clipboard lookup.
    ghostty_surface_t surface = ghostty_surface_new(app, &cfg);
    if (surface) g_active_surface = surface;
    return surface;
}

void pcoip_ghostty_surface_free(ghostty_surface_t surface) {
    if (surface) {
        if (g_active_surface == surface) g_active_surface = NULL;
        ghostty_surface_free(surface);
    }
}

void pcoip_ghostty_surface_set_size(ghostty_surface_t surface, uint32_t width_px, uint32_t height_px) {
    if (surface && width_px > 0 && height_px > 0) {
        ghostty_surface_set_size(surface, width_px, height_px);
    }
}

void pcoip_ghostty_surface_set_content_scale(ghostty_surface_t surface, double scale) {
    if (surface && scale > 0.0) {
        ghostty_surface_set_content_scale(surface, scale, scale);
    }
}

void pcoip_ghostty_surface_set_focus(ghostty_surface_t surface, bool focused) {
    if (surface) ghostty_surface_set_focus(surface, focused);
}

void pcoip_ghostty_surface_set_occlusion(ghostty_surface_t surface, bool visible) {
    if (surface) ghostty_surface_set_occlusion(surface, visible);
}

void pcoip_ghostty_surface_refresh(ghostty_surface_t surface) {
    if (surface) ghostty_surface_refresh(surface);
}

bool pcoip_ghostty_surface_process_exited(ghostty_surface_t surface) {
    return !surface || ghostty_surface_process_exited(surface);
}

bool pcoip_ghostty_surface_key(
    ghostty_surface_t surface,
    int action,
    int mods,
    int consumed_mods,
    uint32_t keycode,
    const char* text,
    uint32_t unshifted_codepoint
) {
    if (!surface) return false;
    ghostty_input_key_s ev = {
        .action = (ghostty_input_action_e)action,
        .mods = (ghostty_input_mods_e)mods,
        .consumed_mods = (ghostty_input_mods_e)consumed_mods,
        .keycode = keycode,
        .text = text,
        .unshifted_codepoint = unshifted_codepoint,
        .composing = false,
    };
    return ghostty_surface_key(surface, ev);
}

void pcoip_ghostty_surface_mouse_pos(ghostty_surface_t surface, double x, double y, int mods) {
    if (surface) {
        ghostty_surface_mouse_pos(surface, x, y, (ghostty_input_mods_e)mods);
    }
}

bool pcoip_ghostty_surface_mouse_button(ghostty_surface_t surface, int state, int button, int mods) {
    if (!surface) return false;
    return ghostty_surface_mouse_button(
        surface,
        (ghostty_input_mouse_state_e)state,
        (ghostty_input_mouse_button_e)button,
        (ghostty_input_mods_e)mods
    );
}

void pcoip_ghostty_surface_mouse_scroll(ghostty_surface_t surface, double dx, double dy, int scroll_mods) {
    if (surface) {
        ghostty_surface_mouse_scroll(surface, dx, dy, (ghostty_input_scroll_mods_t)scroll_mods);
    }
}

void pcoip_ghostty_surface_paste_text(ghostty_surface_t surface, const char* text, size_t len) {
    if (surface && text && len > 0) {
        ghostty_surface_paste_text(surface, text, len);
    }
}

bool pcoip_ghostty_surface_binding_action(ghostty_surface_t surface, const char* action, size_t len) {
    if (!surface || !action || len == 0) return false;
    return ghostty_surface_binding_action(surface, action, len);
}
