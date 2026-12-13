#include <ctype.h>
#include <curses.h>

#include <shared/mem.h>
#include <shared/types.h>
#include <string.h>

#include "ui.h"

static i32 _char = ERR;

void _rect(rect r) {
  u16 x2 = r.x + r.w - 1;
  u16 y2 = r.y + r.h - 1;

  mvhline(r.y, r.x, 0, r.w);
  mvhline(y2, r.x, 0, r.w);
  mvvline(r.y, r.x, 0, r.h);
  mvvline(r.y, x2, 0, r.h);
  mvaddch(r.y, r.x, ACS_ULCORNER);
  mvaddch(y2, r.x, ACS_LLCORNER);
  mvaddch(r.y, x2, ACS_URCORNER);
  mvaddch(y2, x2, ACS_LRCORNER);
}

void ui_init() {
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

void ui_update_input() {
  _char = getch();
}

i32 ui_char() {
  return _char;
}

void ui_begin() {
  erase();
}

void ui_end() {
  refresh();
}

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

bool ui_textinput(rect r, const char *label, ui_textbuf *buf, bool active) {
  r.h = 3;
  bool ret = false;

  u16 cpair = active ? COLOR_RED : COLOR_WHITE;

  attr_set(A_NORMAL, cpair, NULL);
  _rect(r);
  move(r.y + 1, r.x + 1);
  printw("%s", buf->buf);

  if (label) {
    move(r.y, r.x + 1);
    printw("%s", label);
  }

  if (active) {
    if (_char == '\n' || _char == '\r') {
      ret = true;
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
    } else if (isalpha(_char)) {
      if (buf->cur < buf->cap) {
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
