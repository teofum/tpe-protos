#include <assert.h>
#include <ctype.h>
#include <curses.h>
#include <locale.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include <shared/mem.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "ui.h"

#define HLINE L"─"
#define VLINE L"│"
#define R_ULCORNER L"╭"
#define R_URCORNER L"╮"
#define R_LLCORNER L"╰"
#define R_LRCORNER L"╯"
#define BRAILLE(dots) ((wchar_t[]){_braille((dots)), 0})

typedef struct ui_frame ui_frame;
struct ui_frame {
  rect bounds;
  ui_frame *container;
};

static i32 _char = ERR;
static ui_frame *_frame = NULL;

static ui_align _hanchor = UI_START;
static ui_align _vanchor = UI_START;
static ui_align _hanchor_t = UI_START;
static ui_align _vanchor_t = UI_START;

static ui_align _horigin = UI_START;
static ui_align _vorigin = UI_START;
static ui_align _horigin_t = UI_START;
static ui_align _vorigin_t = UI_START;

/* -- Internal drawing helpers ---------------------------------------------- */

/**
 * For dot-matrix drawing with braille characters.
 * Shifts bits so `dots` maps cleanly to individual dots (2x4): from LSB,
 * - Bits 0-3 map to the left column, top to bottom
 * - Bits 4-7 map to the right column, top to bottom
 */
static wchar_t _braille(u8 dots) {
  return 0x2800u | ((dots) & 0x07u) | (((dots) & 0x08u) << 3) |
         (((dots) & 0x70u) >> 1) | ((dots) & 0x80u);
}

static rect _align(
  rect r,
  ui_align hanchor,
  ui_align vanchor,
  ui_align horigin,
  ui_align vorigin
) {
  rect c = _frame != NULL ? _frame->bounds : ui_screen_bounds();

  r.x += c.x;
  if (hanchor != UI_START) r.x += hanchor == UI_CENTER ? c.w / 2 : c.w;
  r.y += c.y;
  if (vanchor != UI_START) r.y += vanchor == UI_CENTER ? c.h / 2 : c.h;

  if (r.w <= 0) r.w += horigin == UI_END ? (r.x - c.x) + 1 : c.w - (r.x - c.x);
  if (r.h <= 0) r.h += vorigin == UI_END ? (r.y - c.y) + 1 : c.h - (r.y - c.y);

  if (horigin != UI_START) r.x -= horigin == UI_CENTER ? r.w / 2 : r.w - 1;
  if (vorigin != UI_START) r.y -= vorigin == UI_CENTER ? r.h / 2 : r.h - 1;

  return r;
}

static rect _align_default(rect r) {
  r = _align(r, _hanchor_t, _vanchor_t, _horigin_t, _vorigin_t);
  _hanchor_t = _hanchor;
  _vanchor_t = _vanchor;
  _horigin_t = _horigin;
  _vorigin_t = _vorigin;
  return r;
}

static void _clear_rect(rect r) {
  for (int y = r.y; y < r.y + r.h; y++)
    for (int x = r.x; x < r.x + r.w; x++) mvaddch(y, x, ' ');
}

static void _hline(i16 y, i16 x, i16 w) {
  move(y, x);
  for_range(_, x, x + w) addwstr(HLINE);
}

static void _vline(i16 y0, i16 x, i16 h) {
  for_range(y, y0, y0 + h) mvaddwstr(y, x, VLINE);
}

static void _rect(rect r) {
  u16 x2 = r.x + r.w - 1;
  u16 y2 = r.y + r.h - 1;

  _hline(r.y, r.x, r.w);
  _hline(y2, r.x, r.w);
  _vline(r.y, r.x, r.h);
  _vline(r.y, x2, r.h);
  mvaddwstr(r.y, r.x, R_ULCORNER);
  mvaddwstr(y2, r.x, R_LLCORNER);
  mvaddwstr(r.y, x2, R_URCORNER);
  mvaddwstr(y2, x2, R_LRCORNER);
}

/* -- UI module lifecycle --------------------------------------------------- */

void ui_init() {
  setlocale(LC_ALL, ""); // Enable UTF-8
  (void) initscr();
  (void) nonl();
  nodelay(stdscr, true); // Nonblocking input
  keypad(stdscr, true);  // Enable non-char keys
  curs_set(false);       // Hide terminal cursor

  if (has_colors()) {
    start_color();

    //     for (int i = 0; i < 9; i++) {
    //       int16_t v = 300 + i * 50;
    //       init_color(C_GRAY + i, v, v, v);
    //       init_pair(CP_GRAYSCALE + i, C_GRAY + i, COLOR_BLACK);
    //     }
    //
    for (int i = 1; i < 16; i++) init_pair(i, i, COLOR_BLACK);
    for (int i = 1; i < 16; i++) init_pair(i + 16, COLOR_BLACK, i);
  }
}

void ui_shutdown() {
  curs_set(true);
  endwin();
}

void ui_begin() {
  erase();
}

void ui_end() {
  refresh();
}

/* -- Input ----------------------------------------------------------------- */

void ui_update_input() {
  _char = getch();
}

i32 ui_char() {
  return _char;
}

/* -- Helpers --------------------------------------------------------------- */

void ui_textbuf_init(ui_textbuf *buf, usize cap) {
  buf->buf = safe_calloc(1, cap + 1);
  buf->cap = cap;
  buf->len = 0;
}

ui_tabindex ui_tabindex_create(u16 n_items) {
  ui_tabindex ti = {.idx = 0, .n_items = n_items};
  return ti;
}

void ui_tabindex_update(ui_tabindex *ti) {
  if (_char == '\t') {
    ui_tabindex_next(ti);
  } else if (_char == KEY_BTAB) {
    ui_tabindex_prev(ti);
  }
}

void ui_tabindex_next(ui_tabindex *ti) {
  ti->idx = (ti->idx == ti->n_items - 1) ? 0 : ti->idx + 1;
}

void ui_tabindex_prev(ui_tabindex *ti) {
  ti->idx = (ti->idx == 0) ? ti->n_items - 1 : ti->idx - 1;
}

bool ui_tabitem(ui_tabindex *ti, u16 idx) {
  return ti->idx == idx;
}

rect ui_screen_bounds() {
  return (rect){.x = 0, .y = 0, .w = COLS, .h = LINES};
}

void ui_anchor(ui_align halign, ui_align valign) {
  _hanchor_t = _hanchor = halign;
  _vanchor_t = _vanchor = valign;
}

void ui_anchor_next(ui_align halign, ui_align valign) {
  _hanchor_t = halign;
  _vanchor_t = valign;
}

void ui_origin(ui_align halign, ui_align valign) {
  _horigin_t = _horigin = halign;
  _vorigin_t = _vorigin = valign;
}

void ui_origin_next(ui_align halign, ui_align valign) {
  _horigin_t = halign;
  _vorigin_t = valign;
}

vec2i ui_avail(vec2i v) {
  rect c = _frame != NULL ? _frame->bounds : ui_screen_bounds();

  if (_hanchor_t != UI_START) v.x += _hanchor_t == UI_CENTER ? c.w / 2 : c.w;
  if (_vanchor_t != UI_START) v.y += _vanchor_t == UI_CENTER ? c.h / 2 : c.h;

  v.y = _horigin_t == UI_END ? v.x + 1 : c.w - v.x;
  v.y = _vorigin_t == UI_END ? v.y + 1 : c.h - v.y;

  return v;
}

/* -- UI Drawing Primitives ------------------------------------------------- */

void ui_hline(i16 x0, i16 y0, i16 w) {
  rect r = _align_default((rect){x0, y0, w, 1});
  _hline(r.y, r.x, r.w);
}

void ui_vline(i16 x0, i16 y0, i16 h) {
  rect r = _align_default((rect){x0, y0, 1, h});
  _vline(r.y, r.x, r.h);
}

void ui_rect(rect r) {
  _rect(_align_default(r));
}

/* -- Frames ---------------------------------------------------------------- */

void ui_frame_begin(rect r, ui_frame_style style, vec2i padding) {
  rect frect = _align_default(r);

  if (style != UI_FRAME_NONE) {
    attr_set(A_NORMAL, COLOR_WHITE, NULL);
    _clear_rect(frect);
  }

  if (style == UI_FRAME_BORDER) {
    _rect(frect);

    padding.x += 1;
    padding.y += 1;
  }

  frect.x += padding.x;
  frect.w -= padding.x * 2;
  frect.y += padding.y;
  frect.h -= padding.y * 2;

  ui_frame *new_frame = new(ui_frame);
  *new_frame = (ui_frame){.bounds = frect, .container = _frame};
  _frame = new_frame;
}

void ui_frame_end() {
  assert(_frame != NULL);
  ui_frame *container = _frame->container;
  free(_frame);
  _frame = container;
}

void ui_window(rect r, const char *title) {
  ui_frame_begin(r, UI_FRAME_BORDER, (vec2i){2, 1});

  attr_set(A_NORMAL, COLOR_WHITE, NULL);

  ui_anchor_next(UI_START, UI_START);
  rect titlebar = _align_default((rect){-3, -2, r.w + 6, 1});

  if (title) {
    // mvaddch(titlebar.y, titlebar.x + 1, ACS_RTEE);
    // mvaddch(titlebar.y, titlebar.x + 4 + strlen(title), ACS_LTEE);

    // attr_set(A_NORMAL, COLOR_WHITE + 16, NULL);
    move(titlebar.y, titlebar.x + 2);
    printw("┐%s┌", title);
  }
}

/* -- Text ------------------------------------------------------------------ */

void _vtext(rect r, bool wrap, bool active, const char *fmt, va_list args) {
  char *str = NULL;
  i32 len = vasprintf(&str, fmt, args);
  assert(len != -1);
  if (!len) {
    free(str);
    return;
  }

  if (r.w == 0 && !wrap) r.w = len;
  r = _align_default(r);
  attr_set(A_NORMAL, COLOR_WHITE + (active ? 16 : 0), NULL);
  if (wrap) {
    // TODO
  } else {
    if (len > r.w) {
      usize offset = min(r.w - 3, 0);
      strlcpy(str + offset, "...", len - offset);
    }
    mvaddnstr(r.y, r.x, str, len);
  }

  free(str);
}

void ui_text(rect r, const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);
  _vtext(r, false, false, fmt, args);
  va_end(args);
}

void ui_text_wrap(rect r, const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);
  _vtext(r, true, false, fmt, args);
  va_end(args);
}

/* -- Button ---------------------------------------------------------------- */

bool ui_button(rect r, const char *label, bool active) {
  r.h = 1;
  r = _align_default(r);

  attr_set(A_NORMAL, active ? COLOR_RED + 16 : COLOR_WHITE, NULL);
  if (active) {
    _clear_rect(r);
  } else {
    mvaddch(r.y, r.x, '[');
    mvaddch(r.y, r.x + r.w - 1, ']');
  }

  r.x += 2;
  r.w -= 4;
  usize len = strlen(label);
  if (len < r.w) r.x += (r.w - len) / 2;
  mvaddnstr(r.y, r.x, label, r.w);

  if (active && (_char == '\n' || _char == '\r')) {
    _char = ERR; // Consume return
    return true;
  }

  return false;
}

/* -- Text Input ------------------------------------------------------------ */

static bool _ui_textinput_impl(
  rect r,
  const char *label,
  ui_textbuf *buf,
  bool active,
  char mask
) {
  r.h = 3;
  r = _align_default(r);

  bool ret = false;

  u16 cpair = active ? COLOR_RED : COLOR_WHITE;
  attr_set(A_NORMAL, cpair, NULL);
  _rect(r);
  move(r.y + 1, r.x + 1);
  if (mask) {
    for (u32 i = 0; i < buf->len; i++) addch(mask);
  } else {
    printw("%s", buf->buf);
  }

  if (label) {
    move(r.y, r.x);
    printw("%s ", label);
  }

  if (active) {
    if (_char == '\n' || _char == '\r') {
      ret = true;
      _char = ERR; // Consume return
    } else if (_char == KEY_LEFT) {
      if (buf->cur > 0) buf->cur--;
    } else if (_char == KEY_RIGHT) {
      if (buf->cur < buf->len) buf->cur++;
    } else if (_char == KEY_BACKSPACE) {
      if (buf->cur > 0) {
        char *at_cur = buf->buf + buf->cur;
        usize len = buf->len - buf->cur + 1;
        memmove(at_cur - 1, at_cur, len);
        buf->cur--;
        buf->len--;
      }
    } else if (isprint(_char)) {
      if (buf->len < buf->cap) {
        if (buf->cur < buf->len) {
          char *at_cur = buf->buf + buf->cur;
          usize len = buf->len - buf->cur;
          memmove(at_cur + 1, at_cur, len);
        }
        buf->buf[buf->cur++] = _char;
        buf->buf[++buf->len] = 0;
      }
    }

    attr_set(A_NORMAL, cpair + 16, NULL);
    char cur_char = buf->buf[buf->cur];
    mvaddch(r.y + 1, r.x + 1 + buf->cur, cur_char == 0 ? ' ' : cur_char);
  }


  return ret;
}

bool ui_textinput(rect r, const char *label, ui_textbuf *buf, bool active) {
  return _ui_textinput_impl(r, label, buf, active, 0);
}

bool ui_maskedinput(rect r, const char *label, ui_textbuf *buf, bool active) {
  return _ui_textinput_impl(r, label, buf, active, '*');
}

/* -- Histogram ------------------------------------------------------------- */

static void _hist_col_b(i16 y0, i16 h, i16 x, u32 lval, u32 rval) {
  for_range(j, 0, h) {
    i16 y = y0 - j;
    u32 ldots = (1 << (min(lval - min(lval, 4 * j), 4))) - 1;
    u32 rdots = (1 << (min(rval - min(rval, 4 * j), 4))) - 1;
    u8 dots = ldots << 4 | rdots;
    dots = reverse_bits_u8(dots);
    mvaddwstr(y, x, BRAILLE(dots));
  }
}

static void _hist_col_t(i16 y0, i16 h, i16 x, u32 lval, u32 rval) {
  for_range(j, 0, h) {
    i16 y = y0 + j;
    u32 ldots = (1 << (min(lval - min(lval, 4 * j), 4))) - 1;
    u32 rdots = (1 << (min(rval - min(rval, 4 * j), 4))) - 1;
    u8 dots = rdots << 4 | ldots;
    mvaddwstr(y, x, BRAILLE(dots));
  }
}

void ui_histogram(
  rect r,
  usize data_len,
  void *data,
  u32 (*getter)(void *, usize)
) {
  bool top_aligned = _vorigin_t == UI_START;
  bool left_aligned = _horigin_t == UI_START;
  r = _align_default(r);
  attr_set(A_NORMAL, COLOR_YELLOW, NULL);

  void (*col_fn)(i16, i16, i16, u32, u32) =
    top_aligned ? _hist_col_t : _hist_col_b;

  i16 x0 = left_aligned ? r.x : r.x + r.w - 1;
  i16 y0 = top_aligned ? r.y : r.y + r.h - 1;
  i16 h = r.h;
  u32 rval = 0;

  data_len = min(data_len, r.w * 2);
  for_range(i, 0, data_len) {
    u32 x = left_aligned ? x0 + i / 2 : x0 - i / 2;
    if (i % 2) {
      col_fn(y0, h, x, getter(data, i), rval);
    } else {
      rval = getter(data, i);
      if (i == data_len - 1) col_fn(y0, h, x, 0, rval);
    }
  }
}

/* -- Progress bar ---------------------------------------------------------- */

void ui_progress(rect r, u64 val, u64 max) {
  static const char *blocks[] = {" ", "▏", "▎", "▍", "▌", "▋", "▊", "▉", "█"};

  r.h = 1;
  r = _align_default(r);

  attr_set(A_NORMAL, COLOR_BLUE, NULL);
  u64 vmax = r.w * 8;
  u64 vval = vmax * val / max;
  for_range(x, 0, r.w) {
    u64 lval = min(8, vval - min(vval, x * 8));
    mvaddstr(r.y, r.x + x, blocks[lval]);
  }
}
