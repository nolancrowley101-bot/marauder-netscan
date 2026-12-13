/*
 * Marauder NetScan - Flipper Zero app
 *
 * Drives the ESP32 Marauder firmware on the Flipper WiFi dev board over UART
 * (header pins 13/14, 115200 baud). Flow:
 *   1. scan for access points        (Marauder: scanall / list -a)
 *   2. pick a network + password     (Marauder: join -a N -p PW)
 *   3. host discovery                (Marauder: pingscan / list -i)
 *   4. TCP port scan of chosen host  (Marauder: portscan -a -t N)
 * Everything is logged to /ext/apps_data/marauder_netscan/ on the SD card.
 *
 * NOTE: nmap itself cannot run on an ESP32. Marauder's built-in ping/port
 * scanner is used instead. Only scan networks you own or are authorised to test.
 */
#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <gui/modules/submenu.h>
#include <gui/modules/text_input.h>
#include <gui/modules/text_box.h>
#include <storage/storage.h>
#include <expansion/expansion.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define TAG "NetScan"

#define BAUD_RATE      115200
#define MAX_APS        48
#define MAX_HOSTS      48
#define SSID_LEN       33
#define PASS_LEN       64
#define LINE_MAX_LEN   192
#define LOG_MAX_CHARS  2400
#define HOST_ALL       0xFFFF
#define DATA_DIR_ROOT  "/ext/apps_data"
#define DATA_DIR       "/ext/apps_data/marauder_netscan"

#define AP_SCAN_MS     10000
#define PING_SCAN_MS   90000
#define JOIN_TIMEOUT   30000
#define PORT_HOST_MAX  (15 * 60 * 1000)
#define PORT_TAIL_MS   60000

typedef enum {
    ViewMenu,
    ViewAps,
    ViewHosts,
    ViewPass,
    ViewMethod,
    ViewLog,
} ViewId;

typedef enum {
    EvtLog = 1,
    EvtJobDone,
} AppEvent;

typedef enum {
    JobApScan,
    JobJoinPing,
    JobPortScan,
} JobType;

typedef struct {
    int idx;
    int ch;
    int rssi;
    char ssid[SSID_LEN];
} ApEntry;

typedef struct {
    int idx;
    char ip[16];
} HostEntry;

typedef struct {
    Gui* gui;
    ViewDispatcher* vd;
    Submenu* menu;
    Submenu* aps_menu;
    Submenu* hosts_menu;
    Submenu* method_menu;
    int method; /* 0 = ping, 1 = ARP */
    TextInput* pass_input;
    TextBox* log_box;

    ViewId cur;
    ViewId log_back;

    Expansion* expansion;
    FuriHalSerialHandle* serial;
    FuriStreamBuffer* rx;
    bool otg_by_us;

    FuriThread* thread;
    volatile bool job_running;
    volatile bool stop;
    JobType job;

    char line[LINE_MAX_LEN];
    size_t line_len;
    volatile uint32_t last_rx;

    ApEntry aps[MAX_APS];
    int ap_count;
    int sel_ap;
    char pass[PASS_LEN];

    HostEntry hosts[MAX_HOSTS];
    int host_count;
    int sel_host;

    FuriString* log;
    FuriMutex* log_mutex;
    volatile bool log_dirty;

    Storage* storage;
    File* file;
    FuriString* report_path;
    bool have_sd;
} App;

/* ------------------------------------------------------------------ */
/* Logging                                                             */
/* ------------------------------------------------------------------ */

static void report_write(App* a, const char* text) {
    if(a->file && storage_file_is_open(a->file)) {
        storage_file_write(a->file, text, strlen(text));
    }
}

static void app_log(App* a, const char* fmt, ...) {
    char tmp[LINE_MAX_LEN];
    va_list args;
    va_start(args, fmt);
    vsnprintf(tmp, sizeof(tmp), fmt, args);
    va_end(args);

    furi_mutex_acquire(a->log_mutex, FuriWaitForever);
    furi_string_cat_str(a->log, tmp);
    furi_string_cat_str(a->log, "\n");
    if(furi_string_size(a->log) > LOG_MAX_CHARS) {
        /* drop oldest ~third, aligned to a line boundary */
        size_t cut = furi_string_search_char(a->log, '\n', LOG_MAX_CHARS / 3);
        if(cut == FURI_STRING_FAILURE) cut = LOG_MAX_CHARS / 3;
        furi_string_right(a->log, cut + 1);
    }
    furi_mutex_release(a->log_mutex);

    report_write(a, tmp);
    report_write(a, "\n");

    if(!a->log_dirty) {
        a->log_dirty = true;
        view_dispatcher_send_custom_event(a->vd, EvtLog);
    }
}

static void log_refresh(App* a) {
    a->log_dirty = false;
    furi_mutex_acquire(a->log_mutex, FuriWaitForever);
    text_box_set_text(a->log_box, furi_string_get_cstr(a->log));
    furi_mutex_release(a->log_mutex);
    text_box_set_focus(a->log_box, TextBoxFocusEnd);
}

/* ------------------------------------------------------------------ */
/* Serial                                                              */
/* ------------------------------------------------------------------ */

static void rx_callback(FuriHalSerialHandle* handle, FuriHalSerialRxEvent event, void* ctx) {
    App* a = ctx;
    if(event == FuriHalSerialRxEventData) {
        uint8_t b = furi_hal_serial_async_rx(handle);
        furi_stream_buffer_send(a->rx, &b, 1, 0);
    }
}

static void tx_cmd(App* a, const char* cmd) {
    furi_hal_serial_tx(a->serial, (const uint8_t*)cmd, strlen(cmd));
    furi_hal_serial_tx(a->serial, (const uint8_t*)"\n", 1);
}

/* Read one line (or time out). On timeout a->line holds any partial text. */
static bool next_line(App* a, uint32_t timeout_ms) {
    uint32_t start = furi_get_tick();
    for(;;) {
        uint32_t elapsed = furi_get_tick() - start;
        if(elapsed >= timeout_ms) {
            a->line[a->line_len] = 0;
            return false;
        }
        uint32_t wait = timeout_ms - elapsed;
        if(wait > 100) wait = 100;
        uint8_t b;
        if(furi_stream_buffer_receive(a->rx, &b, 1, wait) == 0) continue;
        a->last_rx = furi_get_tick();
        if(b == '\n') {
            a->line[a->line_len] = 0;
            a->line_len = 0;
            return true;
        }
        if(b < 0x20 || b > 0x7e) continue; /* drop CR, ESC, binary noise */
        if(a->line_len < LINE_MAX_LEN - 1) a->line[a->line_len++] = (char)b;
    }
}

static void drain(App* a, uint32_t ms) {
    uint32_t start = furi_get_tick();
    while(furi_get_tick() - start < ms) next_line(a, 100);
    a->line_len = 0;
    a->line[0] = 0;
}

/* Make sure the board answers. */
static bool board_ready(App* a) {
    for(int attempt = 0; attempt < 3 && !a->stop; attempt++) {
        a->line_len = 0;
        tx_cmd(a, "stopscan");
        uint32_t start = furi_get_tick();
        while(furi_get_tick() - start < 2500) {
            if(next_line(a, 250) && a->line[0]) {
                drain(a, 300);
                return true;
            }
        }
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* Parsing                                                             */
/* ------------------------------------------------------------------ */

/* "[3][CH:6] My Network -55" or "... -55 (selected)" */
static bool parse_ap(const char* s, ApEntry* ap) {
    if(s[0] != '[') return false;
    ap->idx = atoi(s + 1);
    const char* p = strstr(s, "][CH:");
    if(!p) return false;
    ap->ch = atoi(p + 5);
    p = strchr(p + 5, ']');
    if(!p) return false;
    p++;
    while(*p == ' ') p++;

    char rest[LINE_MAX_LEN];
    strlcpy(rest, p, sizeof(rest));
    char* sel = strstr(rest, " (selected)");
    if(sel) *sel = 0;
    char* last_space = strrchr(rest, ' ');
    ap->rssi = 0;
    if(last_space) {
        ap->rssi = atoi(last_space + 1);
        *last_space = 0;
    }
    strlcpy(ap->ssid, rest, sizeof(ap->ssid));
    return true;
}

/* "[2] 192.168.1.20" */
static bool parse_host(const char* s, HostEntry* h) {
    if(s[0] != '[') return false;
    h->idx = atoi(s + 1);
    const char* p = strchr(s, ']');
    if(!p) return false;
    p++;
    while(*p == ' ') p++;
    if(!isdigit((unsigned char)*p)) return false;
    strlcpy(h->ip, p, sizeof(h->ip));
    return true;
}

static bool is_ip_line(const char* s) {
    int dots = 0;
    if(!*s) return false;
    for(const char* p = s; *p; p++) {
        if(*p == '.')
            dots++;
        else if(!isdigit((unsigned char)*p))
            return false;
    }
    return dots == 3;
}

/* "192.168.1.5: 22" */
static bool parse_open_port(const char* s, char* ip_out, size_t ip_len, int* port) {
    if(!isdigit((unsigned char)s[0])) return false;
    const char* c = strstr(s, ": ");
    if(!c || strncmp(s, "Checking", 8) == 0) return false;
    size_t n = c - s;
    if(n == 0 || n >= ip_len) return false;
    memcpy(ip_out, s, n);
    ip_out[n] = 0;
    if(!is_ip_line(ip_out)) return false;
    *port = atoi(c + 2);
    return *port > 0;
}

/* ------------------------------------------------------------------ */
/* SD report                                                           */
/* ------------------------------------------------------------------ */

static void report_open_new(App* a, const char* ssid) {
    char clean[17];
    size_t n = 0;
    for(const char* p = ssid; *p && n < 16; p++) clean[n++] = isalnum((unsigned char)*p) ? *p : '_';
    clean[n] = 0;
    if(n == 0) strcpy(clean, "net");

    DateTime dt;
    furi_hal_rtc_get_datetime(&dt);
    furi_string_printf(
        a->report_path,
        DATA_DIR "/%s_%04d%02d%02d_%02d%02d%02d.txt",
        clean,
        dt.year,
        dt.month,
        dt.day,
        dt.hour,
        dt.minute,
        dt.second);

    if(!a->have_sd) return;
    storage_simply_mkdir(a->storage, DATA_DIR_ROOT);
    storage_simply_mkdir(a->storage, DATA_DIR);
    if(storage_file_is_open(a->file)) storage_file_close(a->file);
    storage_file_open(
        a->file, furi_string_get_cstr(a->report_path), FSAM_WRITE, FSOM_OPEN_APPEND);
}

static void report_reopen_append(App* a) {
    if(!a->have_sd || furi_string_empty(a->report_path)) return;
    if(storage_file_is_open(a->file)) return;
    storage_file_open(
        a->file, furi_string_get_cstr(a->report_path), FSAM_WRITE, FSOM_OPEN_APPEND);
}

static void report_close(App* a) {
    if(storage_file_is_open(a->file)) storage_file_close(a->file);
}

/* ------------------------------------------------------------------ */
/* Jobs (run on worker thread)                                         */
/* ------------------------------------------------------------------ */

static void job_ap_scan(App* a) {
    a->ap_count = 0;
    app_log(a, "Scanning WiFi...");
    app_log(a, "Press Back to stop");
    if(!board_ready(a)) {
        app_log(a, "No reply from board.");
        app_log(a, "Check: dev board seated,");
        app_log(a, "Marauder flashed, 115200.");
        return;
    }
    tx_cmd(a, "clearlist -a");
    drain(a, 300);
    tx_cmd(a, "scanall");
    while(!a->stop) next_line(a, 250);

    tx_cmd(a, "stopscan");
    drain(a, 700);
    tx_cmd(a, "list -a");
    uint32_t t0 = furi_get_tick();
    while(furi_get_tick() - t0 < 2500) {
        if(next_line(a, 250)) {
            ApEntry ap;
            if(a->ap_count < MAX_APS && parse_ap(a->line, &ap)) a->aps[a->ap_count++] = ap;
        }
    }
    a->stop = false;
    app_log(a, "Found %d networks.", a->ap_count);
}

static bool do_join(App* a, int idx, const char* pw) {
    char cmd[PASS_LEN + 32];
    snprintf(cmd, sizeof(cmd), "join -a %d -p %s", idx, pw);
    a->line_len = 0;
    tx_cmd(a, cmd);

    bool saw = false;
    uint32_t start = furi_get_tick();
    a->last_rx = start;
    while(!a->stop && furi_get_tick() - start < JOIN_TIMEOUT) {
        next_line(a, 300);
        if(strstr(a->line, "Could not connect")) return false;
        if(strstr(a->line, "Connecting")) saw = true;
        if(saw && furi_get_tick() - a->last_rx > 3000) return true;
        if(!saw && furi_get_tick() - start > 6000) {
            app_log(a, "No join output; board may");
            app_log(a, "already be connected.");
            return true;
        }
    }
    return false;
}

static void job_join_ping(App* a) {
    a->host_count = 0;
    ApEntry* ap = &a->aps[a->sel_ap];

    report_open_new(a, ap->ssid);
    app_log(a, "== Marauder NetScan ==");
    app_log(a, "SSID: %s (ch %d)", ap->ssid, ap->ch);
    app_log(a, "Joining...");
    if(!a->have_sd) app_log(a, "WARNING: no SD card, not saving");

    if(!board_ready(a)) {
        app_log(a, "No reply from board.");
        report_close(a);
        return;
    }
    if(!do_join(a, ap->idx, a->pass)) {
        app_log(a, "Join FAILED (bad password/");
        app_log(a, "out of range?).");
        report_close(a);
        return;
    }
    app_log(a, "Joined. %s scanning...", a->method ? "ARP" : "Ping");
    app_log(a, "Press Back to stop & list hosts");

    a->line_len = 0;
    tx_cmd(a, a->method ? "arpscan" : "pingscan");
    while(!a->stop) {
        if(next_line(a, 300) && is_ip_line(a->line)) app_log(a, "UP %s", a->line);
    }
    tx_cmd(a, "stopscan");
    drain(a, 700);
    tx_cmd(a, "list -i");
    uint32_t t0 = furi_get_tick();
    while(furi_get_tick() - t0 < 2500) {
        if(next_line(a, 250)) {
            HostEntry h;
            if(a->host_count < MAX_HOSTS && parse_host(a->line, &h)) a->hosts[a->host_count++] = h;
        }
    }
    a->stop = false;
    app_log(a, "Hosts up: %d", a->host_count);
    for(int i = 0; i < a->host_count; i++) app_log(a, "  [%d] %s", a->hosts[i].idx, a->hosts[i].ip);
    app_log(a, "Saved: %s", furi_string_get_cstr(a->report_path));
    report_close(a);
}

static void scan_one_host(App* a, const HostEntry* h) {
    char cmd[48];
    app_log(a, "-- Port scan %s --", h->ip);
    snprintf(cmd, sizeof(cmd), "portscan -a -t %d", h->idx);
    a->line_len = 0;
    tx_cmd(a, cmd);

    int open_count = 0;
    bool reached_end = false;
    while(!a->stop) {
        if(next_line(a, 300)) {
            char ip[16];
            int port;
            const char* pp;
            if(strncmp(a->line, "Checking IP:", 12) == 0 && (pp = strstr(a->line, "Port: "))) {
                int p = atoi(pp + 6);
                if(p % 10000 == 0) app_log(a, "  ...port %d", p);
                if(p >= 65000 && !reached_end) {
                    reached_end = true;
                    app_log(a, "  ...past port 65000; Back when done");
                }
            } else if(parse_open_port(a->line, ip, sizeof(ip), &port)) {
                app_log(a, "OPEN %s:%d", ip, port);
                open_count++;
            }
        }
    }
    tx_cmd(a, "stopscan");
    drain(a, 700);
    app_log(a, "%s: %d open port(s)", h->ip, open_count);
}

static void job_port_scan(App* a) {
    report_reopen_append(a);
    app_log(a, "Back = stop scan");
    for(int i = 0; i < a->host_count && !a->stop; i++) {
        if(a->sel_host != HOST_ALL && a->sel_host != i) continue;
        scan_one_host(a, &a->hosts[i]);
    }
    a->stop = false;
    app_log(a, "Done. Saved: %s", furi_string_get_cstr(a->report_path));
    report_close(a);
}

static int32_t job_thread(void* ctx) {
    App* a = ctx;
    switch(a->job) {
    case JobApScan:
        job_ap_scan(a);
        break;
    case JobJoinPing:
        job_join_ping(a);
        break;
    case JobPortScan:
        job_port_scan(a);
        break;
    }
    a->job_running = false;
    view_dispatcher_send_custom_event(a->vd, EvtJobDone);
    return 0;
}

/* ------------------------------------------------------------------ */
/* UI                                                                  */
/* ------------------------------------------------------------------ */

static void show(App* a, ViewId v) {
    a->cur = v;
    view_dispatcher_switch_to_view(a->vd, v);
}

static void thread_reap(App* a) {
    if(a->thread) {
        furi_thread_join(a->thread);
        furi_thread_free(a->thread);
        a->thread = NULL;
    }
}

static void start_job(App* a, JobType job, ViewId back_to) {
    thread_reap(a);
    a->job = job;
    a->stop = false;
    a->job_running = true;
    a->log_back = back_to;
    furi_mutex_acquire(a->log_mutex, FuriWaitForever);
    furi_string_reset(a->log);
    furi_mutex_release(a->log_mutex);
    log_refresh(a);
    show(a, ViewLog);
    a->thread = furi_thread_alloc_ex("NetScanJob", 4096, job_thread, a);
    furi_thread_start(a->thread);
}

static void rebuild_aps_menu(App* a);
static void rebuild_hosts_menu(App* a);

static void menu_cb(void* ctx, uint32_t index) {
    App* a = ctx;
    if(index == 0) {
        start_job(a, JobApScan, ViewMenu);
    } else {
        furi_mutex_acquire(a->log_mutex, FuriWaitForever);
        furi_string_set_str(
            a->log,
            "Marauder NetScan\n\n"
            "Needs the Flipper WiFi dev board running ESP32 Marauder.\n\n"
            "1. Scan networks\n2. Pick one, enter password\n3. Choose Ping or ARP scan to find hosts\n"
            "4. Press Back to stop it; hosts list appears\n5. Pick a host (or ALL) for a TCP port scan\n\n"
            "Back during a scan = stop and keep results.\n"
            "Reports: SD /apps_data/marauder_netscan/\n\n"
            "Passwords with spaces are not supported by the Marauder CLI.\n\n"
            "Only scan networks you own or have written permission to test.");
        furi_mutex_release(a->log_mutex);
        a->log_back = ViewMenu;
        log_refresh(a);
        text_box_set_focus(a->log_box, TextBoxFocusStart);
        show(a, ViewLog);
    }
}

static void method_cb(void* ctx, uint32_t index) {
    App* a = ctx;
    a->method = (int)index;
    start_job(a, JobJoinPing, ViewAps);
}

static void pass_done_cb(void* ctx) {
    App* a = ctx;
    show(a, ViewMethod);
}

static void ap_cb(void* ctx, uint32_t index) {
    App* a = ctx;
    a->sel_ap = (int)index;
    a->pass[0] = 0;
    text_input_reset(a->pass_input);
    text_input_set_header_text(a->pass_input, "Password (empty=open net)");
    text_input_set_result_callback(a->pass_input, pass_done_cb, a, a->pass, PASS_LEN, true);
    show(a, ViewPass);
}

static void host_cb(void* ctx, uint32_t index) {
    App* a = ctx;
    a->sel_host = (index == HOST_ALL) ? HOST_ALL : (int)index;
    start_job(a, JobPortScan, ViewHosts);
}

static void rebuild_aps_menu(App* a) {
    submenu_reset(a->aps_menu);
    submenu_set_header(a->aps_menu, "Select network");
    for(int i = 0; i < a->ap_count; i++) {
        char label[64];
        snprintf(
            label,
            sizeof(label),
            "%s  c%d %d",
            a->aps[i].ssid[0] ? a->aps[i].ssid : "<hidden>",
            a->aps[i].ch,
            a->aps[i].rssi);
        submenu_add_item(a->aps_menu, label, i, ap_cb, a);
    }
}

static void rebuild_hosts_menu(App* a) {
    submenu_reset(a->hosts_menu);
    submenu_set_header(a->hosts_menu, "Port scan which host?");
    submenu_add_item(a->hosts_menu, "** ALL hosts **", HOST_ALL, host_cb, a);
    for(int i = 0; i < a->host_count; i++) {
        submenu_add_item(a->hosts_menu, a->hosts[i].ip, i, host_cb, a);
    }
}

static bool custom_event_cb(void* ctx, uint32_t evt) {
    App* a = ctx;
    if(evt == EvtLog) {
        log_refresh(a);
        return true;
    }
    if(evt == EvtJobDone) {
        thread_reap(a);
        log_refresh(a);
        if(a->job == JobApScan && a->ap_count > 0) {
            rebuild_aps_menu(a);
            show(a, ViewAps);
        } else if(a->job == JobJoinPing && a->host_count > 0) {
            rebuild_hosts_menu(a);
            show(a, ViewHosts);
        } else if(a->job == JobPortScan) {
            show(a, ViewHosts);
        }
        /* otherwise stay on the log so the user can read what went wrong */
        return true;
    }
    return false;
}

static bool nav_cb(void* ctx) {
    App* a = ctx;
    switch(a->cur) {
    case ViewMenu:
        return false; /* exit app */
    case ViewAps:
        show(a, ViewMenu);
        return true;
    case ViewHosts:
        show(a, ViewAps);
        return true;
    case ViewPass:
        show(a, ViewAps);
        return true;
    case ViewMethod:
        show(a, ViewPass);
        return true;
    case ViewLog:
        if(a->job_running) {
            a->stop = true;
            app_log(a, "Stopping...");
        } else {
            show(a, a->log_back);
        }
        return true;
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* Entry                                                               */
/* ------------------------------------------------------------------ */

int32_t netscan_app(void* p) {
    UNUSED(p);
    App* a = malloc(sizeof(App));
    memset(a, 0, sizeof(App));

    a->log = furi_string_alloc();
    a->report_path = furi_string_alloc();
    a->log_mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    a->rx = furi_stream_buffer_alloc(2048, 1);

    a->storage = furi_record_open(RECORD_STORAGE);
    a->file = storage_file_alloc(a->storage);
    a->have_sd = (storage_sd_status(a->storage) == FSE_OK);

    /* Free the expansion UART and power the dev board. */
    a->expansion = furi_record_open(RECORD_EXPANSION);
    expansion_disable(a->expansion);
    if(!furi_hal_power_is_otg_enabled()) {
        a->otg_by_us = furi_hal_power_enable_otg();
    }
    a->serial = furi_hal_serial_control_acquire(FuriHalSerialIdUsart);
    furi_check(a->serial);
    furi_hal_serial_init(a->serial, BAUD_RATE);
    furi_hal_serial_async_rx_start(a->serial, rx_callback, a, false);
    furi_delay_ms(1500); /* let the ESP32 boot */

    a->gui = furi_record_open(RECORD_GUI);
    a->vd = view_dispatcher_alloc();
    view_dispatcher_attach_to_gui(a->vd, a->gui, ViewDispatcherTypeFullscreen);
    view_dispatcher_set_event_callback_context(a->vd, a);
    view_dispatcher_set_custom_event_callback(a->vd, custom_event_cb);
    view_dispatcher_set_navigation_event_callback(a->vd, nav_cb);

    a->menu = submenu_alloc();
    submenu_set_header(a->menu, "Marauder NetScan");
    submenu_add_item(a->menu, "Scan WiFi networks", 0, menu_cb, a);
    submenu_add_item(a->menu, "About / safety", 1, menu_cb, a);
    a->aps_menu = submenu_alloc();
    a->hosts_menu = submenu_alloc();
    a->method_menu = submenu_alloc();
    submenu_set_header(a->method_menu, "Host discovery");
    submenu_add_item(a->method_menu, "Ping scan", 0, method_cb, a);
    submenu_add_item(a->method_menu, "ARP scan", 1, method_cb, a);
    a->pass_input = text_input_alloc();
    a->log_box = text_box_alloc();
    text_box_set_font(a->log_box, TextBoxFontText);

    view_dispatcher_add_view(a->vd, ViewMenu, submenu_get_view(a->menu));
    view_dispatcher_add_view(a->vd, ViewAps, submenu_get_view(a->aps_menu));
    view_dispatcher_add_view(a->vd, ViewHosts, submenu_get_view(a->hosts_menu));
    view_dispatcher_add_view(a->vd, ViewPass, text_input_get_view(a->pass_input));
    view_dispatcher_add_view(a->vd, ViewMethod, submenu_get_view(a->method_menu));
    view_dispatcher_add_view(a->vd, ViewLog, text_box_get_view(a->log_box));

    show(a, ViewMenu);
    view_dispatcher_run(a->vd);

    /* shutdown */
    if(a->job_running) a->stop = true;
    thread_reap(a);

    view_dispatcher_remove_view(a->vd, ViewMenu);
    view_dispatcher_remove_view(a->vd, ViewAps);
    view_dispatcher_remove_view(a->vd, ViewHosts);
    view_dispatcher_remove_view(a->vd, ViewPass);
    view_dispatcher_remove_view(a->vd, ViewMethod);
    view_dispatcher_remove_view(a->vd, ViewLog);
    submenu_free(a->menu);
    submenu_free(a->aps_menu);
    submenu_free(a->hosts_menu);
    submenu_free(a->method_menu);
    text_input_free(a->pass_input);
    text_box_free(a->log_box);
    view_dispatcher_free(a->vd);
    furi_record_close(RECORD_GUI);

    furi_hal_serial_async_rx_stop(a->serial);
    furi_hal_serial_deinit(a->serial);
    furi_hal_serial_control_release(a->serial);
    if(a->otg_by_us) furi_hal_power_disable_otg();
    expansion_enable(a->expansion);
    furi_record_close(RECORD_EXPANSION);

    report_close(a);
    storage_file_free(a->file);
    furi_record_close(RECORD_STORAGE);

    furi_stream_buffer_free(a->rx);
    furi_mutex_free(a->log_mutex);
    furi_string_free(a->report_path);
    furi_string_free(a->log);
    free(a);
    return 0;
}
