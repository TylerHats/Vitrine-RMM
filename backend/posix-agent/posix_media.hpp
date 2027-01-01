// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#pragma once

#include "posix_common.hpp"
#include "posix_jpeg.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <thread>

#ifdef __APPLE__
#include <ApplicationServices/ApplicationServices.h>
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <mach-o/dyld.h>
#include <pwd.h>
#include <sys/un.h>
#include <util.h>
#else
#include <grp.h>
#include <pwd.h>
#endif

namespace vitrine_posix {

#ifndef __APPLE__
inline thread_local sigjmp_buf g_vitrineX11IoJmp{};
inline thread_local bool g_vitrineX11IoArmed = false;

extern "C" inline int vitrineX11ErrorHandler(void*, void*) {
  return 0;
}

extern "C" inline int vitrineX11IoErrorHandler(void*) {
  if (g_vitrineX11IoArmed) {
    g_vitrineX11IoArmed = false;
    siglongjmp(g_vitrineX11IoJmp, 1);
  }
  return 0;
}

struct VitrineXRRScreenResources {
  unsigned long timestamp;
  unsigned long configTimestamp;
  int ncrtc;
  unsigned long* crtcs;
  int noutput;
  unsigned long* outputs;
  int nmode;
  void* modes;
};

struct VitrineXRROutputInfo {
  unsigned long timestamp;
  unsigned long crtc;
  char* name;
  int nameLen;
  unsigned long mm_width;
  unsigned long mm_height;
  unsigned short connection;
  unsigned short subpixel_order;
  int ncrtc;
  unsigned long* crtcs;
  int nclone;
  unsigned long* clones;
  int nmode;
  int npreferred;
  unsigned long* modes;
};

struct VitrineXRRCrtcInfo {
  unsigned long timestamp;
  int x;
  int y;
  unsigned int width;
  unsigned int height;
  unsigned long mode;
  unsigned short rotation;
  int noutput;
  unsigned long* outputs;
  unsigned short rotations;
  int npossible;
  unsigned long* possible;
};
#endif

struct VitrineXImage;

struct VitrineXImageFuncs {
  void* create_image;
  int (*destroy_image)(VitrineXImage*);
  unsigned long (*get_pixel)(VitrineXImage*, int, int);
  int (*put_pixel)(VitrineXImage*, int, int, unsigned long);
  VitrineXImage* (*sub_image)(VitrineXImage*, int, int, unsigned int, unsigned int);
  int (*add_pixel)(VitrineXImage*, long);
};

struct VitrineXImage {
  int width;
  int height;
  int xoffset;
  int format;
  char* data;
  int byte_order;
  int bitmap_unit;
  int bitmap_bit_order;
  int bitmap_pad;
  int depth;
  int bytes_per_line;
  int bits_per_pixel;
  unsigned long red_mask;
  unsigned long green_mask;
  unsigned long blue_mask;
  void* obdata;
  VitrineXImageFuncs f;
};

#ifndef __APPLE__
struct VitrineXWindowAttributes {
  int x;
  int y;
  int width;
  int height;
  int border_width;
  int depth;
  void* visual;
  unsigned long root;
  int c_class;
  int bit_gravity;
  int win_gravity;
  int backing_store;
  unsigned long backing_planes;
  unsigned long backing_pixel;
  int save_under;
  unsigned long colormap;
  int map_installed;
  int map_state;
  long all_event_masks;
  long your_event_mask;
  long do_not_propagate_mask;
  int override_redirect;
  void* screen;
};

struct VitrineXClientMessageEvent {
  int type;
  unsigned long serial;
  int send_event;
  void* display;
  unsigned long window;
  unsigned long message_type;
  int format;
  union {
    char b[20];
    short s[10];
    long l[5];
  } data;
  long pad[16];
};

struct VitrineX11Fns {
  void* (*open)(const char*) = nullptr;
  int (*close)(void*) = nullptr;
  int (*screen)(void*) = nullptr;
  unsigned long (*root)(void*, int) = nullptr;
  int (*width)(void*, int) = nullptr;
  int (*height)(void*, int) = nullptr;
  VitrineXImage* (*getImage)(void*, unsigned long, int, int, unsigned int, unsigned int, unsigned long, int) = nullptr;
  int (*destroyImg)(VitrineXImage*) = nullptr;
  unsigned long (*strKeysym)(const char*) = nullptr;
  unsigned int (*keycode)(void*, unsigned long) = nullptr;
  unsigned long (*keycodeToKeysym)(void*, unsigned int, int) = nullptr;
  int (*flush)(void*) = nullptr;
  void (*setAuth)(char*, int, char*, int) = nullptr;
  typedef int (*VitrineXErrFn)(void*, void*);
  typedef int (*VitrineXIoErrFn)(void*);
  VitrineXErrFn (*setErr)(VitrineXErrFn) = nullptr;
  VitrineXIoErrFn (*setIoErr)(VitrineXIoErrFn) = nullptr;
  int (*motion)(void*, int, int, int, unsigned long) = nullptr;
  int (*button)(void*, unsigned int, int, unsigned long) = nullptr;
  int (*key)(void*, unsigned int, int, unsigned long) = nullptr;
  VitrineXRRScreenResources* (*xrrGetResCur)(void*, unsigned long) = nullptr;
  VitrineXRRScreenResources* (*xrrGetRes)(void*, unsigned long) = nullptr;
  void (*xrrFreeRes)(VitrineXRRScreenResources*) = nullptr;
  VitrineXRROutputInfo* (*xrrGetOut)(void*, VitrineXRRScreenResources*, unsigned long) = nullptr;
  void (*xrrFreeOut)(VitrineXRROutputInfo*) = nullptr;
  VitrineXRRCrtcInfo* (*xrrGetCrtc)(void*, VitrineXRRScreenResources*, unsigned long) = nullptr;
  void (*xrrFreeCrtc)(VitrineXRRCrtcInfo*) = nullptr;
  unsigned long (*xrrGetPrimary)(void*, unsigned long) = nullptr;
  int (*xfree)(void*) = nullptr;
  void* (*xfixesGetCursorImage)(void*) = nullptr;
  unsigned long (*internAtom)(void*, const char*, int) = nullptr;
  int (*getWindowProperty)(void*, unsigned long, unsigned long, long, long, int, unsigned long, unsigned long*, int*, unsigned long*, unsigned long*, unsigned char**) = nullptr;
  int (*queryTree)(void*, unsigned long, unsigned long*, unsigned long*, unsigned long**, unsigned int*) = nullptr;
  int (*getWindowAttributes)(void*, unsigned long, VitrineXWindowAttributes*) = nullptr;
  int (*mapRaised)(void*, unsigned long) = nullptr;
  int (*setInputFocus)(void*, unsigned long, int, unsigned long) = nullptr;
  int (*getInputFocus)(void*, unsigned long*, int*) = nullptr;
  int (*sendEvent)(void*, unsigned long, int, long, void*) = nullptr;
  int (*getWMProtocols)(void*, unsigned long, unsigned long**, int*) = nullptr;
};

struct VitrineXFixesCursorImage {
  short x;
  short y;
  unsigned short width;
  unsigned short height;
  unsigned short xhot;
  unsigned short yhot;
  unsigned long cursor_serial;
  unsigned long* pixels;
};

struct X11PodDisplayRect {
  int left;
  int top;
  int width;
  int height;
  int primary;
  char name[64];
};

// POD-only helpers so siglongjmp never unwinds across non-trivial C++ frames
inline __attribute__((noinline)) void* x11PodOpenDisplay(
    const VitrineX11Fns* fns,
    const char* dispName,
    char* protoMut,
    int protoLen,
    char* ckMut,
    int ckLen,
    bool* outIoErr) {
  *outIoErr = false;
  if (sigsetjmp(g_vitrineX11IoJmp, 1) != 0) {
    g_vitrineX11IoArmed = false;
    *outIoErr = true;
    return nullptr;
  }
  g_vitrineX11IoArmed = true;
  if (fns->setAuth && protoMut && protoLen > 0 && ckMut && ckLen > 0) {
    fns->setAuth(protoMut, protoLen, ckMut, ckLen);
  }
  void* d = fns->open(dispName);
  g_vitrineX11IoArmed = false;
  return d;
}

inline __attribute__((noinline)) int x11PodQueryDisplays(
    const VitrineX11Fns* fns,
    void* disp,
    unsigned long rootWin,
    X11PodDisplayRect* outRects,
    int maxRects,
    int* outRootW,
    int* outRootH,
    int scr,
    bool* outIoErr) {
  *outIoErr = false;
  int count = 0;
  if (sigsetjmp(g_vitrineX11IoJmp, 1) != 0) {
    g_vitrineX11IoArmed = false;
    *outIoErr = true;
    return 0;
  }
  g_vitrineX11IoArmed = true;
  *outRootW = fns->width(disp, scr);
  *outRootH = fns->height(disp, scr);
  if (fns->xrrFreeRes && fns->xrrGetCrtc && fns->xrrFreeCrtc) {
    VitrineXRRScreenResources* res = fns->xrrGetResCur ? fns->xrrGetResCur(disp, rootWin)
                                                       : (fns->xrrGetRes ? fns->xrrGetRes(disp, rootWin) : nullptr);
    if (res) {
      unsigned long primaryOut = fns->xrrGetPrimary ? fns->xrrGetPrimary(disp, rootWin) : 0;
      for (int ci = 0; ci < res->ncrtc && count < maxRects; ++ci) {
        VitrineXRRCrtcInfo* ciInfo = fns->xrrGetCrtc(disp, res, res->crtcs[ci]);
        if (!ciInfo) continue;
        if (ciInfo->width > 0 && ciInfo->height > 0 && ciInfo->mode != 0) {
          X11PodDisplayRect r{};
          r.left = ciInfo->x;
          r.top = ciInfo->y;
          r.width = static_cast<int>(ciInfo->width);
          r.height = static_cast<int>(ciInfo->height);
          r.primary = 0;
          std::snprintf(r.name, sizeof(r.name), "Display %d", count + 1);
          if (fns->xrrGetOut && fns->xrrFreeOut && ciInfo->noutput > 0 && ciInfo->outputs) {
            for (int oi = 0; oi < ciInfo->noutput; ++oi) {
              if (ciInfo->outputs[oi] == primaryOut && primaryOut != 0) r.primary = 1;
              if (oi == 0) {
                VitrineXRROutputInfo* oInfo = fns->xrrGetOut(disp, res, ciInfo->outputs[0]);
                if (oInfo) {
                  if (oInfo->name && oInfo->nameLen > 0) {
                    int cp = oInfo->nameLen < 60 ? oInfo->nameLen : 60;
                    std::memcpy(r.name, oInfo->name, static_cast<size_t>(cp));
                    r.name[cp] = '\0';
                  }
                  fns->xrrFreeOut(oInfo);
                }
              }
            }
          }
          outRects[count++] = r;
        }
        fns->xrrFreeCrtc(ciInfo);
      }
      fns->xrrFreeRes(res);
    }
  }
  g_vitrineX11IoArmed = false;
  return count;
}

inline __attribute__((noinline)) VitrineXImage* x11PodGetImage(
    const VitrineX11Fns* fns,
    void* disp,
    unsigned long rootWin,
    int x,
    int y,
    unsigned int w,
    unsigned int h,
    bool* outIoErr) {
  *outIoErr = false;
  if (sigsetjmp(g_vitrineX11IoJmp, 1) != 0) {
    g_vitrineX11IoArmed = false;
    *outIoErr = true;
    return nullptr;
  }
  g_vitrineX11IoArmed = true;
  VitrineXImage* img = fns->getImage(disp, rootWin, x, y, w, h, 0xFFFFFFFFul, 2 /* ZPixmap */);
  g_vitrineX11IoArmed = false;
  return img;
}

inline __attribute__((noinline)) void x11PodSendKeyCode(
    const VitrineX11Fns* fns,
    void* disp,
    unsigned int kc,
    int isDown,
    bool* outIoErr) {
  if (!kc || !fns->key) return;
  if (sigsetjmp(g_vitrineX11IoJmp, 1) != 0) {
    g_vitrineX11IoArmed = false;
    *outIoErr = true;
    return;
  }
  g_vitrineX11IoArmed = true;
  fns->key(disp, kc, isDown, 0);
  g_vitrineX11IoArmed = false;
}

inline __attribute__((noinline)) void x11PodSendMouse(
    const VitrineX11Fns* fns,
    void* disp,
    int cx,
    int cy,
    unsigned int btn,
    int btnAction /* -1=move only, 0=up, 1=down, 2=click */,
    bool* outIoErr) {
  if (sigsetjmp(g_vitrineX11IoJmp, 1) != 0) {
    g_vitrineX11IoArmed = false;
    *outIoErr = true;
    return;
  }
  g_vitrineX11IoArmed = true;
  if (fns->motion && cx >= 0 && cy >= 0) {
    fns->motion(disp, -1, cx, cy, 0);
  }
  if (fns->button && btn > 0) {
    if (btnAction == 2) {
      fns->button(disp, btn, 1, 0);
      fns->button(disp, btn, 0, 0);
    } else if (btnAction == 0 || btnAction == 1) {
      fns->button(disp, btn, btnAction, 0);
    }
  }
  g_vitrineX11IoArmed = false;
}

inline __attribute__((noinline)) void x11PodFlush(
    const VitrineX11Fns* fns,
    void* disp,
    bool* outIoErr) {
  if (!fns->flush) return;
  if (sigsetjmp(g_vitrineX11IoJmp, 1) != 0) {
    g_vitrineX11IoArmed = false;
    *outIoErr = true;
    return;
  }
  g_vitrineX11IoArmed = true;
  fns->flush(disp);
  g_vitrineX11IoArmed = false;
}

inline __attribute__((noinline)) VitrineXFixesCursorImage* x11PodGetCursorImage(
    const VitrineX11Fns* fns,
    void* disp,
    bool* outIoErr) {
  if (!fns->xfixesGetCursorImage) return nullptr;
  if (sigsetjmp(g_vitrineX11IoJmp, 1) != 0) {
    g_vitrineX11IoArmed = false;
    *outIoErr = true;
    return nullptr;
  }
  g_vitrineX11IoArmed = true;
  VitrineXFixesCursorImage* ci = reinterpret_cast<VitrineXFixesCursorImage*>(fns->xfixesGetCursorImage(disp));
  g_vitrineX11IoArmed = false;
  return ci;
}

inline __attribute__((noinline)) unsigned long x11PodInternAtom(
    const VitrineX11Fns* fns,
    void* disp,
    const char* name,
    int onlyIfExists,
    bool* outIoErr) {
  if (!fns->internAtom) return 0;
  if (sigsetjmp(g_vitrineX11IoJmp, 1) != 0) {
    g_vitrineX11IoArmed = false;
    *outIoErr = true;
    return 0;
  }
  g_vitrineX11IoArmed = true;
  unsigned long a = fns->internAtom(disp, name, onlyIfExists);
  g_vitrineX11IoArmed = false;
  return a;
}

inline __attribute__((noinline)) int x11PodGetWindowProperty(
    const VitrineX11Fns* fns,
    void* disp,
    unsigned long win,
    unsigned long prop,
    long longLen,
    unsigned long reqType,
    unsigned long* outType,
    int* outFmt,
    unsigned long* outNItems,
    unsigned char** outData,
    bool* outIoErr) {
  *outData = nullptr;
  *outNItems = 0;
  if (!fns->getWindowProperty || !win || !prop) return -1;
  if (sigsetjmp(g_vitrineX11IoJmp, 1) != 0) {
    g_vitrineX11IoArmed = false;
    *outIoErr = true;
    return -1;
  }
  g_vitrineX11IoArmed = true;
  unsigned long bytesAfter = 0;
  int rc = fns->getWindowProperty(
      disp, win, prop, 0, longLen, 0 /* False */, reqType,
      outType, outFmt, outNItems, &bytesAfter, outData);
  g_vitrineX11IoArmed = false;
  return rc;
}

inline __attribute__((noinline)) int x11PodQueryTree(
    const VitrineX11Fns* fns,
    void* disp,
    unsigned long win,
    unsigned long** outChildren,
    unsigned int* outNChildren,
    bool* outIoErr) {
  *outChildren = nullptr;
  *outNChildren = 0;
  if (!fns->queryTree || !win) return 0;
  if (sigsetjmp(g_vitrineX11IoJmp, 1) != 0) {
    g_vitrineX11IoArmed = false;
    *outIoErr = true;
    return 0;
  }
  g_vitrineX11IoArmed = true;
  unsigned long dummyRoot = 0, dummyParent = 0;
  int rc = fns->queryTree(disp, win, &dummyRoot, &dummyParent, outChildren, outNChildren);
  g_vitrineX11IoArmed = false;
  return rc;
}

inline __attribute__((noinline)) int x11PodGetWindowAttributes(
    const VitrineX11Fns* fns,
    void* disp,
    unsigned long win,
    VitrineXWindowAttributes* outAttrs,
    bool* outIoErr) {
  if (!fns->getWindowAttributes || !win) return 0;
  if (sigsetjmp(g_vitrineX11IoJmp, 1) != 0) {
    g_vitrineX11IoArmed = false;
    *outIoErr = true;
    return 0;
  }
  g_vitrineX11IoArmed = true;
  int rc = fns->getWindowAttributes(disp, win, outAttrs);
  g_vitrineX11IoArmed = false;
  return rc;
}

inline __attribute__((noinline)) unsigned long x11PodGetInputFocus(
    const VitrineX11Fns* fns,
    void* disp,
    bool* outIoErr) {
  if (!fns->getInputFocus) return 0;
  if (sigsetjmp(g_vitrineX11IoJmp, 1) != 0) {
    g_vitrineX11IoArmed = false;
    *outIoErr = true;
    return 0;
  }
  g_vitrineX11IoArmed = true;
  unsigned long focusWin = 0;
  int revertTo = 0;
  fns->getInputFocus(disp, &focusWin, &revertTo);
  g_vitrineX11IoArmed = false;
  return focusWin;
}

inline __attribute__((noinline)) void x11PodFocusWindow(
    const VitrineX11Fns* fns,
    void* disp,
    unsigned long rootWin,
    unsigned long targetWin,
    unsigned long netActiveAtom,
    bool* outIoErr) {
  if (!targetWin) return;
  if (sigsetjmp(g_vitrineX11IoJmp, 1) != 0) {
    g_vitrineX11IoArmed = false;
    *outIoErr = true;
    return;
  }
  g_vitrineX11IoArmed = true;
  if (fns->mapRaised) fns->mapRaised(disp, targetWin);
  if (fns->sendEvent && netActiveAtom) {
    VitrineXClientMessageEvent ev{};
    ev.type = 33; // ClientMessage
    ev.send_event = 1;
    ev.display = disp;
    ev.window = targetWin;
    ev.message_type = netActiveAtom;
    ev.format = 32;
    ev.data.l[0] = 2; // pager/remote request
    ev.data.l[1] = 0; // CurrentTime
    ev.data.l[2] = 0;
    fns->sendEvent(disp, rootWin, 0 /* False */, (1L << 20) | (1L << 19) /* SubstructureRedirect|SubstructureNotify */, &ev);
  }
  if (fns->setInputFocus) {
    fns->setInputFocus(disp, targetWin, 1 /* RevertToParent */, 0 /* CurrentTime */);
  }
  if (fns->flush) fns->flush(disp);
  g_vitrineX11IoArmed = false;
}

inline __attribute__((noinline)) void x11PodCloseWindow(
    const VitrineX11Fns* fns,
    void* disp,
    unsigned long rootWin,
    unsigned long targetWin,
    unsigned long netCloseAtom,
    unsigned long wmProtoAtom,
    unsigned long wmDelAtom,
    bool* outIoErr) {
  if (!targetWin) return;
  if (sigsetjmp(g_vitrineX11IoJmp, 1) != 0) {
    g_vitrineX11IoArmed = false;
    *outIoErr = true;
    return;
  }
  g_vitrineX11IoArmed = true;
  bool sentWmDelete = false;
  if (fns->sendEvent && fns->getWMProtocols && wmProtoAtom && wmDelAtom) {
    unsigned long* protos = nullptr;
    int pCount = 0;
    if (fns->getWMProtocols(disp, targetWin, &protos, &pCount) != 0 && protos && pCount > 0) {
      for (int i = 0; i < pCount; ++i) {
        if (protos[i] == wmDelAtom) {
          VitrineXClientMessageEvent ev{};
          ev.type = 33; // ClientMessage
          ev.send_event = 1;
          ev.display = disp;
          ev.window = targetWin;
          ev.message_type = wmProtoAtom;
          ev.format = 32;
          ev.data.l[0] = static_cast<long>(wmDelAtom);
          ev.data.l[1] = 0; // CurrentTime
          fns->sendEvent(disp, targetWin, 0 /* False */, 0L /* NoEventMask */, &ev);
          sentWmDelete = true;
          break;
        }
      }
      if (fns->xfree) fns->xfree(protos);
    }
  }
  if (fns->sendEvent && netCloseAtom) {
    VitrineXClientMessageEvent ev{};
    ev.type = 33; // ClientMessage
    ev.send_event = 1;
    ev.display = disp;
    ev.window = targetWin;
    ev.message_type = netCloseAtom;
    ev.format = 32;
    ev.data.l[0] = 0; // CurrentTime
    ev.data.l[1] = 2; // source indication: pager
    fns->sendEvent(disp, rootWin, 0 /* False */, (1L << 20) | (1L << 19), &ev);
  } else if (!sentWmDelete && fns->sendEvent && wmProtoAtom && wmDelAtom) {
    VitrineXClientMessageEvent ev{};
    ev.type = 33;
    ev.send_event = 1;
    ev.display = disp;
    ev.window = targetWin;
    ev.message_type = wmProtoAtom;
    ev.format = 32;
    ev.data.l[0] = static_cast<long>(wmDelAtom);
    ev.data.l[1] = 0;
    fns->sendEvent(disp, targetWin, 0, 0L, &ev);
  }
  if (fns->flush) fns->flush(disp);
  g_vitrineX11IoArmed = false;
}
#endif

class PosixMediaManager {
 public:
  WsClient* wsPtr = nullptr;
  std::thread worker;
  std::atomic<bool> stopReq{false};
  std::mutex queueMtx;

  std::string serverUrl;
  std::string agentToken;
  bool allowSelfSignedTls = false;

  std::string sessionId;
  std::string mode = "interactive";
  std::atomic<int> targetFps{30};
  std::atomic<bool> lockFps{false};
  std::atomic<int> maxWidth{1920};
  std::atomic<int> quality{75};
  std::atomic<int> selectedMonitorIndex{-1};
  std::atomic<bool> monitorSwitchRequested{false};
  std::atomic<bool> macQualityUpdateRequested{false};
  std::atomic<int> activeCodecId{0}; // 0=jpeg, 1=h264, 2=vp9, 3=av1
  std::atomic<bool> forceH264Keyframe{false};
  std::atomic<bool> showRemoteCursor{true};
  static int parsePosixCodecId(const std::string& raw) {
    std::string c = toLowerAscii(trimStr(raw));
    if (c == "h264" || c == "1") return 1;
    if (c == "vp9" || c == "2") return 2;
    if (c == "av1" || c == "3") return 3;
    return 0;
  }
  static const char* posixCodecIdToName(int cid) {
    if (cid == 1) return "h264";
    if (cid == 2) return "vp9";
    if (cid == 3) return "av1";
    return "jpeg";
  }
  std::atomic<uint32_t> macMouseButtons_{0};
  std::atomic<bool> blockUserInput{false};
  std::atomic<bool> blankUserScreen{false};
  std::atomic<bool> privacyUpdateRequested{false};
  JsonVal pendingPrivacyMsg;

  pid_t xvfbPid = -1;
  pid_t wmPid = -1;
  pid_t ghostDbusPid = -1;
  std::string ghostDisplay;
  std::string ghostXauthPath;
  std::vector<uint8_t> ghostCookieVec;
  std::string ghostXdgDir;
  std::string ghostDbusAddr;
  std::vector<pid_t> ghostChildPids;
  bool pendingInitialGhostApp = false;
  std::vector<std::string> pendingLaunches;
  struct GhostWinAction {
    std::string kind; // "focus" | "close"
    std::string windowId;
  };
  std::vector<GhostWinAction> pendingWindowActions;

  struct InboundEv {
    std::string kind;
    int x = 0;
    int y = 0;
    std::string button;
    int deltaY = 0;
    std::string key;
    int keyCode = 0;
    std::string text;
    bool ctrl = false;
    bool shift = false;
    bool alt = false;
    bool meta = false;
  };
  std::vector<InboundEv> inputEvents;

  PosixMediaManager() = default;
  ~PosixMediaManager() {
    stop();
    cleanupGhostProcesses();
  }
  PosixMediaManager(const PosixMediaManager&) = delete;
  PosixMediaManager& operator=(const PosixMediaManager&) = delete;

  void setServerAuth(const std::string& srv, const std::string& tok, bool insecure) {
    serverUrl = srv;
    agentToken = tok;
    allowSelfSignedTls = insecure;
  }

  void sendStatus(
      const std::string& sid,
      const std::string& state,
      const std::string& detail,
      const std::string& ghostDisp = "",
      const std::string& displaysJson = "",
      int activeMonitorIdx = -2,
      const std::string& windowsJson = "") {
    if (!wsPtr || !wsPtr->connected.load()) return;
    std::string j = "{\"type\":\"media_status\",\"sessionId\":\"" + jsonEscape(sid) +
        "\",\"state\":\"" + jsonEscape(state) + "\",\"detail\":\"" + jsonEscape(detail) + "\"";
    if (!ghostDisp.empty()) j += ",\"ghostDesktop\":\"" + jsonEscape(ghostDisp) + "\"";
    if (!displaysJson.empty()) j += ",\"displays\":" + displaysJson;
    if (activeMonitorIdx >= -1) j += ",\"activeMonitorIndex\":" + std::to_string(activeMonitorIdx);
    if (!windowsJson.empty()) j += ",\"windows\":" + windowsJson;
    j += "}";
    wsPtr->sendText(j);
  }

  void start(WsClient* ws, const JsonVal& msg) {
    stop();
    if (!ws) return;
    std::string sid = msg.getStr("sessionId");
    if (sid.empty()) return;
    wsPtr = ws;
    sessionId = std::move(sid);

    mode = msg.getStr("mode", "interactive");
    targetFps.store(static_cast<int>(std::max<int64_t>(2, std::min<int64_t>(60, msg.getInt("fps", 30)))));
    maxWidth.store(static_cast<int>(std::max<int64_t>(640, std::min<int64_t>(3840, msg.getInt("maxWidth", 1920)))));
    quality.store(static_cast<int>(std::max<int64_t>(30, std::min<int64_t>(95, msg.getInt("quality", 75)))));
    selectedMonitorIndex.store(static_cast<int>(std::max<int64_t>(-1, std::min<int64_t>(32, msg.getInt("monitorIndex", -1)))));
    monitorSwitchRequested.store(false);
    macQualityUpdateRequested.store(false);
    activeCodecId.store(parsePosixCodecId(msg.getStr("codec", "jpeg")));
    forceH264Keyframe.store(true);
    showRemoteCursor.store(msg.getBool("showRemoteCursor", true));
    blockUserInput.store(false);
    blankUserScreen.store(false);
    privacyUpdateRequested.store(false);

    {
      std::lock_guard<std::mutex> lk(queueMtx);
      inputEvents.clear();
      pendingLaunches.clear();
      pendingWindowActions.clear();
      pendingPrivacyMsg = JsonVal();
      pendingInitialGhostApp = (mode == "ghost");
    }

    stopReq.store(false);
    worker = std::thread(&PosixMediaManager::runLoop, this);
  }

  struct PosixAnnotationOverlay {
    std::mutex mtx;
    pid_t pid = -1;
    int stdinFd = -1;

    static void closeFdSafe(int& fd) {
      if (fd >= 0) { ::close(fd); fd = -1; }
    }

    void stopLocked() {
      closeFdSafe(stdinFd);
      if (pid > 0) {
        ::kill(pid, SIGTERM);
        int status = 0;
        for (int i = 0; i < 10; ++i) {
          pid_t r = ::waitpid(pid, &status, WNOHANG);
          if (r == pid || r < 0) break;
          usleep(20000);
        }
        ::kill(pid, SIGKILL);
        ::waitpid(pid, &status, WNOHANG);
        pid = -1;
      }
    }

    void stop() {
      std::lock_guard<std::mutex> lk(mtx);
      stopLocked();
    }

    bool ensureStartedLocked() {
      if (pid > 0 && stdinFd >= 0) {
        int st = 0;
        if (::waitpid(pid, &st, WNOHANG) == 0) return true;
        closeFdSafe(stdinFd);
        pid = -1;
      }
      int pfd[2]{-1, -1};
      if (::pipe(pfd) != 0) return false;
      pid_t cpid = ::fork();
      if (cpid < 0) {
        ::close(pfd[0]);
        ::close(pfd[1]);
        return false;
      }
      if (cpid == 0) {
        ::dup2(pfd[0], STDIN_FILENO);
        ::close(pfd[0]);
        ::close(pfd[1]);
        int dn = ::open("/dev/null", O_WRONLY);
        if (dn >= 0) {
          ::dup2(dn, STDOUT_FILENO);
          ::dup2(dn, STDERR_FILENO);
          ::close(dn);
        }
#ifdef __APPLE__
        const char* jxa =
            "ObjC.import('AppKit'); ObjC.import('Foundation');"
            "var items=[];"
            "function hexCol(h){if(!h||h.length!==7)return $.NSColor.redColor;"
            "var r=parseInt(h.slice(1,3),16)/255,g=parseInt(h.slice(3,5),16)/255,b=parseInt(h.slice(5,7),16)/255;"
            "return $.NSColor.colorWithCalibratedRedGreenBlueAlpha(r,g,b,1);}"
            "var sc=$.NSScreen.mainScreen.frame;"
            "ObjC.registerSubclass({name:'VAnnView',superclass:'NSView',methods:{"
            "'drawRect:':{types:['void',['{CGRect={CGPoint=dd}{CGSize=dd}}']],implementation:function(rect){"
            "$.NSColor.clearColor.set(); $.NSRectFill(rect);"
            "var w=rect.size.width,h=rect.size.height;"
            "for(var i=0;i<items.length;i++){var it=items[i];if(!it.points||!it.points.length)continue;"
            "hexCol(it.color).set();var bp=$.NSBezierPath.bezierPath;bp.lineWidth=Math.max(1,it.width||4);"
            "bp.lineCapStyle=$.NSLineCapStyleRound;bp.lineJoinStyle=$.NSLineJoinStyleRound;"
            "var p0=it.points[0],pN=it.points[it.points.length-1];"
            "var x1=p0[0]*w,y1=(1-p0[1])*h,x2=pN[0]*w,y2=(1-pN[1])*h;"
            "if(it.tool==='rect'){bp.appendBezierPathWithRect($.NSMakeRect(Math.min(x1,x2),Math.min(y1,y2),Math.abs(x2-x1),Math.abs(y2-y1)));bp.stroke();}"
            "else if(it.tool==='circle'){bp.appendBezierPathWithOvalInRect($.NSMakeRect(Math.min(x1,x2),Math.min(y1,y2),Math.abs(x2-x1),Math.abs(y2-y1)));bp.stroke();}"
            "else if(it.tool==='arrow'){bp.moveToPoint($.NSMakePoint(x1,y1));bp.lineToPoint($.NSMakePoint(x2,y2));bp.stroke();"
            "var ang=Math.atan2(y2-y1,x2-x1),hl=Math.max(14,(it.width||4)*3.5),ah=$.NSBezierPath.bezierPath;"
            "ah.moveToPoint($.NSMakePoint(x2,y2));"
            "ah.lineToPoint($.NSMakePoint(x2-hl*Math.cos(ang-0.52),y2-hl*Math.sin(ang-0.52)));"
            "ah.lineToPoint($.NSMakePoint(x2-hl*Math.cos(ang+0.52),y2-hl*Math.sin(ang+0.52)));ah.closePath();ah.fill();}"
            "else{bp.moveToPoint($.NSMakePoint(x1,y1));for(var j=1;j<it.points.length;j++){var pj=it.points[j];bp.lineToPoint($.NSMakePoint(pj[0]*w,(1-pj[1])*h));}bp.stroke();}"
            "}}}}});"
            "var app=$.NSApplication.sharedApplication;app.setActivationPolicy($.NSApplicationActivationPolicyAccessory);"
            "var win=$.NSWindow.alloc.initWithContentRectStyleMaskBackingDefer(sc,0,$.NSBackingStoreBuffered,false);"
            "win.setBackgroundColor($.NSColor.clearColor);win.setOpaque(false);win.setIgnoresMouseEvents(true);"
            "win.setLevel(1000);var v=$.VAnnView.alloc.initWithFrame($.NSMakeRect(0,0,sc.size.width,sc.size.height));"
            "win.setContentView(v);win.makeKeyAndOrderFront(null);"
            "var fh=$.NSFileHandle.fileHandleWithStandardInput;"
            "var buf='';"
            "fh.readInBackgroundAndNotify;"
            "var nc=$.NSNotificationCenter.defaultCenter;"
            "ObjC.registerSubclass({name:'VAnnObs',superclass:'NSObject',methods:{'onData:':{types:['void',['id']],implementation:function(n){"
            "var d=n.userInfo.objectForKey($.NSFileHandleNotificationDataItem);"
            "if(!d||d.length===0){app.terminate(null);return;}"
            "var s=ObjC.unwrap($.NSString.alloc.initWithDataEncoding(d,$.NSUTF8StringEncoding))||'';"
            "buf+=s;var lines=buf.split('\\n');buf=lines.pop()||'';"
            "for(var k=0;k<lines.length;k++){try{var m=JSON.parse(lines[k]);"
            "if(m.action==='clear'){items=[];}else if(m.action==='undo'){items.pop();}"
            "else if(m.points&&m.points.length){var idx=-1;for(var q=0;q<items.length;q++){if(items[q].id===m.id){idx=q;break;}}"
            "if(idx>=0)items[idx]=m;else items.push(m);}}catch(e){}}"
            "v.setNeedsDisplay(true);fh.readInBackgroundAndNotify;}}}});"
            "var obs=$.VAnnObs.alloc.init;"
            "nc.addObserverSelectorNameObject(obs,'onData:',$.NSFileHandleReadCompletionNotification,fh);"
            "app.run;";
        uid_t cUid = 0;
        if (::geteuid() == 0 && detectActiveMacConsoleUid(cUid)) {
          std::string uidStr = std::to_string(static_cast<unsigned long>(cUid));
          ::execl("/bin/launchctl", "launchctl", "asuser", uidStr.c_str(),
                  "/usr/bin/osascript", "-l", "JavaScript", "-e", jxa, static_cast<char*>(nullptr));
        }
        ::execlp("osascript", "osascript", "-l", "JavaScript", "-e", jxa, static_cast<char*>(nullptr));
#else
        const char* py =
            "import sys,json,threading,math\n"
            "try:\n"
            " import gi; gi.require_version('Gtk','3.0')\n"
            " from gi.repository import Gtk,Gdk,GLib\n"
            " import cairo\n"
            "except Exception: sys.exit(0)\n"
            "items=[]; lock=threading.Lock()\n"
            "def hexcol(h):\n"
            " if not h or len(h)!=7: return (0.94,0.27,0.27)\n"
            " try: return (int(h[1:3],16)/255.0,int(h[3:5],16)/255.0,int(h[5:7],16)/255.0)\n"
            " except Exception: return (0.94,0.27,0.27)\n"
            "win=Gtk.Window(type=Gtk.WindowType.TOPLEVEL)\n"
            "win.set_decorated(False); win.set_app_paintable(True); win.set_keep_above(True)\n"
            "win.set_accept_focus(False); win.set_skip_taskbar_hint(True); win.set_skip_pager_hint(True)\n"
            "scr=win.get_screen(); vis=scr.get_rgba_visual()\n"
            "if vis: win.set_visual(vis)\n"
            "da=Gtk.DrawingArea()\n"
            "def on_draw(w,cr):\n"
            " cr.set_operator(cairo.OPERATOR_SOURCE); cr.set_source_rgba(0,0,0,0); cr.paint()\n"
            " cr.set_operator(cairo.OPERATOR_OVER); cr.set_line_cap(cairo.LINE_CAP_ROUND); cr.set_line_join(cairo.LINE_JOIN_ROUND)\n"
            " ww,hh=w.get_allocated_width(),w.get_allocated_height()\n"
            " with lock:\n"
            "  snap=list(items)\n"
            " for it in snap:\n"
            "  pts=it.get('points') or []\n"
            "  if not pts: continue\n"
            "  r,g,b=hexcol(it.get('color'))\n"
            "  cr.set_source_rgba(r,g,b,1.0); lw=max(1,int(it.get('width') or 4)); cr.set_line_width(lw)\n"
            "  x1,y1=pts[0][0]*ww,pts[0][1]*hh; x2,y2=pts[-1][0]*ww,pts[-1][1]*hh\n"
            "  t=it.get('tool','pen')\n"
            "  if t=='rect': cr.rectangle(min(x1,x2),min(y1,y2),abs(x2-x1),abs(y2-y1)); cr.stroke()\n"
            "  elif t=='circle':\n"
            "   rx,ry=max(1.0,abs(x2-x1)/2.0),max(1.0,abs(y2-y1)/2.0)\n"
            "   cr.save(); cr.translate((x1+x2)/2.0,(y1+y2)/2.0); cr.scale(rx,ry); cr.arc(0,0,1,0,2*math.pi); cr.restore(); cr.stroke()\n"
            "  elif t=='arrow':\n"
            "   cr.move_to(x1,y1); cr.line_to(x2,y2); cr.stroke()\n"
            "   ang=math.atan2(y2-y1,x2-x1); hl=max(14,lw*3.5)\n"
            "   cr.move_to(x2,y2); cr.line_to(x2-hl*math.cos(ang-0.52),y2-hl*math.sin(ang-0.52)); cr.line_to(x2-hl*math.cos(ang+0.52),y2-hl*math.sin(ang+0.52)); cr.close_path(); cr.fill()\n"
            "  else:\n"
            "   cr.move_to(x1,y1)\n"
            "   for p in pts[1:]: cr.line_to(p[0]*ww,p[1]*hh)\n"
            "   cr.stroke()\n"
            " return False\n"
            "da.connect('draw',on_draw); win.add(da); win.fullscreen(); win.show_all()\n"
            "try: win.input_shape_combine_region(cairo.Region())\n"
            "except Exception: pass\n"
            "def reader():\n"
            " for line in sys.stdin:\n"
            "  try: m=json.loads(line)\n"
            "  except Exception: continue\n"
            "  act=m.get('action')\n"
            "  with lock:\n"
            "   if act=='clear': items.clear()\n"
            "   elif act=='undo':\n"
            "    if items: items.pop()\n"
            "   elif m.get('points'):\n"
            "    mid=m.get('id'); hit=False\n"
            "    for i,ex in enumerate(items):\n"
            "     if mid and ex.get('id')==mid: items[i]=m; hit=True; break\n"
            "    if not hit:\n"
            "     items.append(m)\n"
            "     if len(items)>200: del items[0]\n"
            "  GLib.idle_add(da.queue_draw)\n"
            " GLib.idle_add(Gtk.main_quit)\n"
            "threading.Thread(target=reader,daemon=True).start()\n"
            "Gtk.main()\n";
        ::execlp("python3", "python3", "-c", py, static_cast<char*>(nullptr));
#endif
        _exit(127);
      }
      ::close(pfd[0]);
      pid = cpid;
      stdinFd = pfd[1];
      return true;
    }

    void sendJsonLine(const std::string& line) {
      std::lock_guard<std::mutex> lk(mtx);
      if (!ensureStartedLocked()) return;
      std::string out = line + "\n";
      const char* p = out.data();
      size_t rem = out.size();
      while (rem > 0) {
        ssize_t n = ::write(stdinFd, p, rem);
        if (n <= 0) {
          stopLocked();
          return;
        }
        p += n;
        rem -= static_cast<size_t>(n);
      }
    }
  } annOverlay;

  void stop() {
    annOverlay.stop();
    macMouseButtons_.store(0, std::memory_order_relaxed);
    blockUserInput.store(false);
    blankUserScreen.store(false);
    privacyUpdateRequested.store(false);
    stopReq.store(true);
    if (worker.joinable()) {
      worker.join();
    }
    // Keep Linux Ghost Xvfb + WM + apps persistent across reconnects/mode switches.
    // Cleanup only happens on explicit "ghost_clear" or agent shutdown.
    sessionId.clear();
    wsPtr = nullptr;
  }

  void handleControl(const JsonVal& msg, const std::string& mtype) {
    if (sessionId.empty()) return;
    if (mtype == "media_stop") {
      std::string stopSid = msg.getStr("sessionId");
      if (!stopSid.empty() && stopSid != sessionId) return;
      stop();
      return;
    }
    if (mtype == "ghost_clear") {
      cleanupGhostProcesses();
      return;
    }
    if (mtype == "ghost_launch") {
      std::string cmd = trimStr(msg.getStr("command"));
      if (cmd.empty()) cmd = trimStr(msg.getStr("app", "terminal"));
      std::lock_guard<std::mutex> lk(queueMtx);
      if (pendingLaunches.size() < 64) pendingLaunches.push_back(cmd);
      return;
    }
    if (mtype == "ghost_focus_window" || mtype == "ghost_close_window") {
      std::string winId = trimStr(msg.getStr("windowId"));
      if (!winId.empty()) {
        std::lock_guard<std::mutex> lk(queueMtx);
        if (pendingWindowActions.size() < 64) {
          pendingWindowActions.push_back({mtype == "ghost_focus_window" ? "focus" : "close", winId});
        }
      }
      return;
    }
    if (mtype == "set_quality") {
      quality.store(static_cast<int>(std::max<int64_t>(30, std::min<int64_t>(95, msg.getInt("quality", quality.load())))));
      targetFps.store(static_cast<int>(std::max<int64_t>(2, std::min<int64_t>(60, msg.getInt("fps", targetFps.load())))));
      maxWidth.store(static_cast<int>(std::max<int64_t>(640, std::min<int64_t>(3840, msg.getInt("maxWidth", maxWidth.load())))));
      if (msg.get("lockFps")) lockFps.store(msg.getBool("lockFps", false));
      macQualityUpdateRequested.store(true);
      return;
    }
    if (mtype == "media_annotate") {
      if (toLowerAscii(msg.getStr("action")) == "clear") {
        annOverlay.stop();
      } else {
        annOverlay.sendJsonLine(serializeJson(msg));
      }
      return;
    }
    if (mtype == "select_monitor") {
      int64_t idx = msg.getInt("monitorIndex", -1);
      if (idx >= -1 && idx <= 32) {
        selectedMonitorIndex.store(static_cast<int>(idx));
        monitorSwitchRequested.store(true);
      }
      return;
    }
    if (mtype == "set_codec") {
      activeCodecId.store(parsePosixCodecId(msg.getStr("codec", "jpeg")));
      forceH264Keyframe.store(true);
      macQualityUpdateRequested.store(true);
      return;
    }
    if (mtype == "request_keyframe") {
      forceH264Keyframe.store(true);
      macQualityUpdateRequested.store(true);
      return;
    }
    if (mtype == "set_cursor_options") {
      showRemoteCursor.store(msg.getBool("showRemoteCursor", true));
      macQualityUpdateRequested.store(true);
      return;
    }
    if (mtype == "set_privacy_mode") {
      if (mode == "ghost") return;
      blockUserInput.store(msg.getBool("blockInput", false));
      blankUserScreen.store(msg.getBool("blankScreen", false));
      {
        std::lock_guard<std::mutex> lk(queueMtx);
        pendingPrivacyMsg = msg;
      }
      privacyUpdateRequested.store(true);
      return;
    }
    if (mtype == "send_combo" || mtype == "send_sas") {
      std::string combo = (mtype == "send_sas") ? "ctrl_alt_del" : toLowerAscii(trimStr(msg.getStr("combo")));
      if (!combo.empty()) {
        InboundEv ev;
        ev.kind = "send_combo";
        ev.text = std::move(combo);
        std::lock_guard<std::mutex> lk(queueMtx);
        if (inputEvents.size() < 256) inputEvents.push_back(std::move(ev));
      }
      return;
    }
    if (mtype == "media_clipboard") {
      std::string txt = msg.getStr("text");
      if (txt.empty()) txt = msg.getStr("content");
      if (!txt.empty() && txt.size() <= 65536) {
        InboundEv ev;
        ev.kind = "clipboard";
        ev.text = std::move(txt);
        std::lock_guard<std::mutex> lk(queueMtx);
        if (inputEvents.size() < 256) inputEvents.push_back(std::move(ev));
      }
      return;
    }
    if (mtype == "media_clipboard_pull") {
      InboundEv ev;
      ev.kind = "clipboard_pull";
      std::lock_guard<std::mutex> lk(queueMtx);
      if (inputEvents.size() < 256) inputEvents.push_back(std::move(ev));
      return;
    }
    if (mtype == "media_input") {
      InboundEv ev;
      ev.kind = msg.getStr("event");
      ev.x = static_cast<int>(msg.getInt("x", 0));
      ev.y = static_cast<int>(msg.getInt("y", 0));
      ev.button = msg.getStr("button", "left");
      ev.deltaY = static_cast<int>(msg.getInt("deltaY", 0));
      ev.key = msg.getStr("key");
      ev.keyCode = static_cast<int>(msg.getInt("keyCode", 0));
      ev.text = msg.getStr("text");
      ev.ctrl = msg.getBool("ctrl", false);
      ev.shift = msg.getBool("shift", false);
      ev.alt = msg.getBool("alt", false);
      ev.meta = msg.getBool("meta", false);
      std::lock_guard<std::mutex> lk(queueMtx);
      if (inputEvents.size() < 256) inputEvents.push_back(std::move(ev));
    }
  }

 private:
  static bool fileExists(const std::string& p) {
    struct stat st{};
    return ::stat(p.c_str(), &st) == 0;
  }

  static std::string findBinaryInPath(const std::vector<std::string>& names) {
    const char* pathEnv = ::getenv("PATH");
    std::string pStr = pathEnv ? pathEnv : "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
    for (const auto& name : names) {
      if (name.empty()) continue;
      if (name[0] == '/') {
        if (::access(name.c_str(), X_OK) == 0) return name;
        continue;
      }
      std::stringstream ss(pStr);
      std::string dir;
      while (std::getline(ss, dir, ':')) {
        if (dir.empty()) continue;
        std::string full = dir + "/" + name;
        if (::access(full.c_str(), X_OK) == 0) return full;
      }
    }
    return "";
  }

  static bool writeFdAll(int fd, const char* buf, size_t len) {
    if (fd < 0) return false;
    size_t off = 0;
    while (off < len) {
      ssize_t w = ::write(fd, buf + off, len - off);
      if (w > 0) {
        off += static_cast<size_t>(w);
      } else if (w < 0 && errno == EINTR) {
        continue;
      } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        struct pollfd pfd{fd, POLLOUT, 0};
        int pr = 0;
        do {
          pr = ::poll(&pfd, 1, 500);
        } while (pr < 0 && errno == EINTR);
        if (pr <= 0) return false;
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) return false;
        if ((pfd.revents & POLLHUP) != 0 && (pfd.revents & POLLOUT) == 0) return false;
      } else {
        return false;
      }
    }
    return true;
  }

  static void waitOrKillChild(pid_t pid, int graceMs, bool killGroup = false) {
    if (pid <= 0) return;
    int iters = std::max(1, graceMs / 25);
    for (int i = 0; i < iters; ++i) {
      int st = 0;
      pid_t r = ::waitpid(pid, &st, WNOHANG);
      if (r == pid || r < 0) return;
      std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    if (killGroup) ::kill(-pid, SIGKILL);
    ::kill(pid, SIGKILL);
    int st = 0;
    while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
  }

  static void terminateProcessGroup(pid_t pid, bool waitReap) {
    if (pid <= 0) return;
    ::kill(-pid, SIGTERM);
    ::kill(pid, SIGTERM);
    for (int i = 0; i < 8; ++i) {
      int st = 0;
      pid_t r = ::waitpid(pid, &st, WNOHANG);
      if (r == pid || r < 0) return;
      std::this_thread::sleep_for(std::chrono::milliseconds(40));
    }
    ::kill(-pid, SIGKILL);
    ::kill(pid, SIGKILL);
    if (waitReap) {
      int st = 0;
      while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    } else {
      int st = 0;
      ::waitpid(pid, &st, WNOHANG);
    }
  }

  static std::string resolveSecureRuntimeRoot() {
    std::vector<std::string> candidates;
    uid_t myUid = ::geteuid();
    if (myUid == 0) {
      candidates.push_back("/run/vitrine-agent");
      candidates.push_back("/var/run/vitrine-agent");
    }
    if (const char* xdg = ::getenv("XDG_RUNTIME_DIR"); xdg && xdg[0] == '/') {
      candidates.push_back(std::string(xdg) + "/vitrine-agent");
    }
    if (const char* home = ::getenv("HOME"); home && home[0] == '/') {
      candidates.push_back(std::string(home) + "/.local/state/vitrine-agent");
    }
    int openFlags = O_RDONLY | O_NOFOLLOW;
#ifdef O_DIRECTORY
    openFlags |= O_DIRECTORY;
#endif
#ifdef O_CLOEXEC
    openFlags |= O_CLOEXEC;
#endif
    for (const auto& dir : candidates) {
      if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) continue;
      int fd = ::open(dir.c_str(), openFlags);
      if (fd < 0) continue;
      setFdCloexec(fd);
      struct stat st{};
      bool ok = (::fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == myUid && ::fchmod(fd, 0700) == 0);
      ::close(fd);
      if (ok) return dir;
    }
    return "";
  }

  static void appendBeU16(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
    buf.push_back(static_cast<uint8_t>(v & 0xff));
  }

  static void appendXauthEntry(
      std::vector<uint8_t>& buf,
      uint16_t family,
      const std::string& addr,
      const std::string& dispNum,
      const std::string& protoName,
      const uint8_t* cookie,
      uint16_t cookieLen) {
    appendBeU16(buf, family);
    appendBeU16(buf, static_cast<uint16_t>(addr.size()));
    buf.insert(buf.end(), addr.begin(), addr.end());
    appendBeU16(buf, static_cast<uint16_t>(dispNum.size()));
    buf.insert(buf.end(), dispNum.begin(), dispNum.end());
    appendBeU16(buf, static_cast<uint16_t>(protoName.size()));
    buf.insert(buf.end(), protoName.begin(), protoName.end());
    appendBeU16(buf, cookieLen);
    buf.insert(buf.end(), cookie, cookie + cookieLen);
  }

  static bool writePrivateXauthFile(const std::string& xauthFile, const std::string& dispNum, uint8_t outCookie[16]) {
    if (!fillCsprngBytes(outCookie, 16)) return false;

    char hostBuf[256]{};
    if (::gethostname(hostBuf, sizeof(hostBuf) - 1) != 0 || hostBuf[0] == '\0') {
      std::snprintf(hostBuf, sizeof(hostBuf), "localhost");
    }

    std::vector<uint8_t> raw;
    appendXauthEntry(raw, 256 /* FamilyLocal */, hostBuf, dispNum, "MIT-MAGIC-COOKIE-1", outCookie, 16);
    appendXauthEntry(raw, 65535 /* FamilyWild */, "", dispNum, "MIT-MAGIC-COOKIE-1", outCookie, 16);

    ::unlink(xauthFile.c_str());
    int flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = ::open(xauthFile.c_str(), flags, 0600);
    if (fd < 0) return false;
    setFdCloexec(fd);
    size_t off = 0;
    bool ok = true;
    while (off < raw.size()) {
      ssize_t w = ::write(fd, raw.data() + off, raw.size() - off);
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) { ok = false; break; }
      off += static_cast<size_t>(w);
    }
    ::fchmod(fd, 0600);
    ::close(fd);
    if (!ok) ::unlink(xauthFile.c_str());
    return ok;
  }

  static bool readXauthCookieForDisplay(
      const std::string& xauthPath,
      const std::string& dispStr,
      std::string& outProto,
      std::vector<uint8_t>& outCookie) {
    outProto.clear();
    outCookie.clear();
    if (xauthPath.empty()) return false;
    int fd = ::open(xauthPath.c_str(), O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 262144) {
      ::close(fd);
      return false;
    }
    std::vector<uint8_t> buf(static_cast<size_t>(st.st_size));
    size_t off = 0;
    while (off < buf.size()) {
      ssize_t r = ::read(fd, buf.data() + off, buf.size() - off);
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) break;
      off += static_cast<size_t>(r);
    }
    ::close(fd);
    buf.resize(off);

    std::string targetNum = dispStr;
    size_t col = targetNum.find(':');
    if (col != std::string::npos) targetNum = targetNum.substr(col + 1);
    size_t dot = targetNum.find('.');
    if (dot != std::string::npos) targetNum = targetNum.substr(0, dot);

    auto readU16 = [&](size_t& p, uint16_t& v) -> bool {
      if (p + 2 > buf.size()) return false;
      v = static_cast<uint16_t>((buf[p] << 8) | buf[p + 1]);
      p += 2;
      return true;
    };
    auto readStr = [&](size_t& p, std::string& s) -> bool {
      uint16_t n = 0;
      if (!readU16(p, n) || p + n > buf.size()) return false;
      s.assign(reinterpret_cast<const char*>(buf.data() + p), n);
      p += n;
      return true;
    };

    size_t p = 0;
    while (p < buf.size()) {
      uint16_t fam = 0, dataLen = 0;
      std::string addr, num, proto;
      if (!readU16(p, fam) || !readStr(p, addr) || !readStr(p, num) ||
          !readStr(p, proto) || !readU16(p, dataLen) || p + dataLen > buf.size()) {
        break;
      }
      if ((num.empty() || num == targetNum) && proto == "MIT-MAGIC-COOKIE-1" && dataLen > 0) {
        outProto = proto;
        outCookie.assign(buf.begin() + static_cast<ptrdiff_t>(p), buf.begin() + static_cast<ptrdiff_t>(p + dataLen));
        return true;
      }
      p += dataLen;
    }
    return false;
  }

  void cleanupGhostProcesses() {
    for (pid_t p : ghostChildPids) {
      terminateProcessGroup(p, true);
    }
    ghostChildPids.clear();
    if (wmPid > 0) {
      terminateProcessGroup(wmPid, true);
      wmPid = -1;
    }
    if (ghostDbusPid > 0) {
      terminateProcessGroup(ghostDbusPid, true);
      ghostDbusPid = -1;
    }
    if (xvfbPid > 0) {
      terminateProcessGroup(xvfbPid, true);
      xvfbPid = -1;
    }
    if (!ghostDisplay.empty() && ghostDisplay[0] == ':') {
      std::string dispNum = ghostDisplay.substr(1);
      std::string sockPath = "/tmp/.X11-unix/X" + dispNum;
      std::string lockPath = "/tmp/.X" + dispNum + "-lock";
      ::unlink(sockPath.c_str());
      ::unlink(lockPath.c_str());
    }
    if (!ghostXauthPath.empty()) {
      ::unlink(ghostXauthPath.c_str());
      ghostXauthPath.clear();
    }
    if (!ghostXdgDir.empty()) {
      removeTreeNoFollow(ghostXdgDir);
      ghostXdgDir.clear();
    }
    ghostDbusAddr.clear();
    ghostDisplay.clear();
  }

  pid_t spawnOnDisplay(const std::string& disp, const std::string& cmdLine) {
    std::map<std::string, std::string> envOverrides;
    std::vector<std::string> unsetKeys;
    if (!disp.empty()) {
      envOverrides["DISPLAY"] = disp;
      if (!ghostXauthPath.empty()) envOverrides["XAUTHORITY"] = ghostXauthPath;
      else unsetKeys.push_back("XAUTHORITY");
      if (!ghostXdgDir.empty()) envOverrides["XDG_RUNTIME_DIR"] = ghostXdgDir;
      unsetKeys.push_back("WAYLAND_DISPLAY");
      if (!ghostDbusAddr.empty()) envOverrides["DBUS_SESSION_BUS_ADDRESS"] = ghostDbusAddr;
      else unsetKeys.push_back("DBUS_SESSION_BUS_ADDRESS");
      envOverrides["GDK_BACKEND"] = "x11";
      envOverrides["GSK_RENDERER"] = "cairo";
      envOverrides["LIBGL_ALWAYS_SOFTWARE"] = "1";
    }
    std::vector<std::string> envStorage;
    std::vector<char*> envPtrs;
    buildMergedEnv(envOverrides, envStorage, envPtrs, unsetKeys);
    // Direct argv execution without /bin/sh -c avoids shell parsing of Ghost launch commands
    std::vector<std::string> tokens;
    size_t i = 0;
    while (i < cmdLine.size()) {
      while (i < cmdLine.size() && (cmdLine[i] == ' ' || cmdLine[i] == '\t')) ++i;
      if (i >= cmdLine.size()) break;
      std::string tok;
      if (cmdLine[i] == '\'' || cmdLine[i] == '"') {
        char q = cmdLine[i++];
        while (i < cmdLine.size() && cmdLine[i] != q) tok.push_back(cmdLine[i++]);
        if (i < cmdLine.size()) ++i;
      } else {
        while (i < cmdLine.size() && cmdLine[i] != ' ' && cmdLine[i] != '\t') tok.push_back(cmdLine[i++]);
      }
      if (!tok.empty()) tokens.push_back(std::move(tok));
    }
    if (tokens.empty()) return -1;
    std::vector<char*> argv;
    argv.reserve(tokens.size() + 1);
    for (auto& t : tokens) argv.push_back(&t[0]);
    argv.push_back(nullptr);

    pid_t pid = ::fork();
    if (pid == 0) {
      ::setsid();
      int nullFd = ::open("/dev/null", O_RDWR);
      if (nullFd >= 0) {
        ::dup2(nullFd, STDIN_FILENO);
        ::dup2(nullFd, STDOUT_FILENO);
        ::dup2(nullFd, STDERR_FILENO);
      }
      closeAllFdsFrom(STDERR_FILENO + 1);
      ::execve(argv[0], argv.data(), envPtrs.data());
      ::_exit(127);
    }
    return pid;
  }

  static const char* ghostVteTerminalScript() {
    return R"VGHOST(
import os, sys, pty, fcntl, termios, signal
import gi
gi.require_version('Gtk', '3.0')
gi.require_version('Vte', '2.91')
from gi.repository import Gtk, Gdk, Pango, Vte

shell = os.environ.get('SHELL') or '/bin/bash'
if not os.path.exists(shell):
    shell = '/bin/sh'
cmd = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] else ''

mfd, sfd = pty.openpty()
pid = os.fork()
if pid == 0:
    os.setsid()
    try:
        fcntl.ioctl(sfd, termios.TIOCSCTTY, 0)
    except Exception:
        pass
    os.dup2(sfd, 0)
    os.dup2(sfd, 1)
    os.dup2(sfd, 2)
    if mfd > 2: os.close(mfd)
    if sfd > 2: os.close(sfd)
    os.environ['TERM'] = 'xterm-256color'
    if cmd:
        os.execl(shell, shell, '-c', cmd)
    os.execl(shell, shell, '-i')
    os._exit(127)
os.close(sfd)

win = Gtk.Window(title='Vitrine Ghost Session Terminal')
win.set_default_size(980, 620)
win.move(48, 36)
term = Vte.Terminal()
term.set_font(Pango.FontDescription.from_string('Monospace 11'))
bg, fg = Gdk.RGBA(), Gdk.RGBA()
bg.parse('#0b1120'); fg.parse('#e2e8f0')
term.set_color_background(bg)
term.set_color_foreground(fg)
term.set_pty(Vte.Pty.new_foreign_sync(mfd))
term.connect('child-exited', lambda *_a: Gtk.main_quit())
win.connect('destroy', lambda *_a: Gtk.main_quit())
sc = Gtk.ScrolledWindow()
sc.add(term)
win.add(sc)
win.show_all()
term.grab_focus()
try:
    Gtk.main()
finally:
    try:
        os.kill(pid, signal.SIGTERM)
    except Exception:
        pass
)VGHOST";
  }

  static bool isSafeGhostCmd(const std::string& raw) {
    if (raw.empty() || raw.size() > 128) return false;
    for (unsigned char c : raw) {
      if (c <= 0x20 || c == 0x7F) return false;
      if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')) {
        return false;
      }
    }
    return true;
  }

  void launchGhostApp(const std::string& disp, const std::string& appReq) {
    std::string cmd;
    std::string req = toLowerAscii(trimStr(appReq));
    std::string dbusRun = ghostDbusAddr.empty() ? findBinaryInPath({"dbus-run-session"}) : "";
    auto wrapDbus = [&](const std::string& inner) -> std::string {
      if (inner.empty() || dbusRun.empty()) return inner;
      return dbusRun + " -- " + inner;
    };

    if (req.empty() || req == "terminal" || req == "bash" || req == "sh" || req == "xterm" ||
        req == "htop" || req == "top" || req == "gnome-terminal" || req == "konsole" || req == "xfce4-terminal") {
      std::string innerCmd = (req == "htop" || req == "top") ? req : "";
      std::vector<std::string> termOrder = {"xterm", "xfce4-terminal", "konsole", "gnome-terminal", "lxterminal", "mate-terminal"};
      if (req == "gnome-terminal" || req == "konsole" || req == "xfce4-terminal") {
        termOrder.insert(termOrder.begin(), req);
      }
      std::string classicTerm = findBinaryInPath(termOrder);
      if (!classicTerm.empty()) {
        if (classicTerm.find("xterm") != std::string::npos) {
          cmd = classicTerm + " -geometry 110x34 -fa Monospace -fs 11 -bg '#0b1120' -fg '#e2e8f0'";
          if (!innerCmd.empty()) cmd += " -e " + innerCmd;
        } else {
          cmd = wrapDbus(classicTerm + (innerCmd.empty() ? "" : (" -e " + innerCmd)));
        }
      } else {
        std::string pyBin = findBinaryInPath({"python3"});
        if (!pyBin.empty()) {
          std::map<std::string, std::string> envOverrides;
          std::vector<std::string> unsetKeys = {"WAYLAND_DISPLAY"};
          envOverrides["DISPLAY"] = disp;
          if (!ghostXauthPath.empty()) envOverrides["XAUTHORITY"] = ghostXauthPath;
          else unsetKeys.push_back("XAUTHORITY");
          if (!ghostXdgDir.empty()) envOverrides["XDG_RUNTIME_DIR"] = ghostXdgDir;
          if (!ghostDbusAddr.empty()) envOverrides["DBUS_SESSION_BUS_ADDRESS"] = ghostDbusAddr;
          else unsetKeys.push_back("DBUS_SESSION_BUS_ADDRESS");
          envOverrides["GDK_BACKEND"] = "x11";
          envOverrides["GSK_RENDERER"] = "cairo";
          envOverrides["LIBGL_ALWAYS_SOFTWARE"] = "1";
          std::vector<std::string> envStorage;
          std::vector<char*> envPtrs;
          buildMergedEnv(envOverrides, envStorage, envPtrs, unsetKeys);
          std::string pyScript(ghostVteTerminalScript());
          const char* pyArgv[] = {pyBin.c_str(), "-I", "-c", pyScript.c_str(), innerCmd.c_str(), nullptr};

          pid_t pid = ::fork();
          if (pid == 0) {
            ::setsid();
            int nullFd = ::open("/dev/null", O_RDWR);
            if (nullFd >= 0) {
              ::dup2(nullFd, STDIN_FILENO);
              ::dup2(nullFd, STDOUT_FILENO);
              ::dup2(nullFd, STDERR_FILENO);
            }
            closeAllFdsFrom(STDERR_FILENO + 1);
            ::execve(pyBin.c_str(), const_cast<char* const*>(pyArgv), envPtrs.data());
            ::_exit(127);
          }
          if (pid > 0) ghostChildPids.push_back(pid);
          return;
        }
      }
    } else if (req == "settings" || req == "gnome-control-center" || req == "systemsettings" ||
               req == "control" || req == "control.exe") {
      std::vector<std::string> cands = (req == "systemsettings")
          ? std::vector<std::string>{"systemsettings", "systemsettings5", "gnome-control-center", "xfce4-settings-manager", "mate-control-center"}
          : std::vector<std::string>{"gnome-control-center", "systemsettings", "systemsettings5", "xfce4-settings-manager", "mate-control-center", "lxappearance"};
      std::string bin = findBinaryInPath(cands);
      if (!bin.empty()) cmd = wrapDbus(bin);
    } else if (req == "file-manager" || req == "explorer" || req == "explorer.exe" ||
               req == "nautilus" || req == "dolphin" || req == "thunar") {
      std::vector<std::string> cands = {"nautilus", "dolphin", "thunar", "pcmanfm", "nemo", "caja"};
      if (req == "nautilus" || req == "dolphin" || req == "thunar") {
        cands.insert(cands.begin(), req);
      }
      std::string bin = findBinaryInPath(cands);
      if (!bin.empty()) cmd = wrapDbus(bin);
    } else if (isSafeGhostCmd(appReq)) {
      std::string trimmed = trimStr(appReq);
      size_t sp = trimmed.find(' ');
      std::string firstTok = (sp == std::string::npos) ? trimmed : trimmed.substr(0, sp);
      std::string resolved = findBinaryInPath({firstTok});
      if (!resolved.empty()) {
        std::string rest = (sp == std::string::npos) ? "" : trimmed.substr(sp);
        cmd = wrapDbus(resolved + rest);
      }
    }
    if (cmd.empty()) return;
    pid_t cpid = spawnOnDisplay(disp, cmd);
    if (cpid > 0) ghostChildPids.push_back(cpid);
  }

  void sendEncodedFrame(const std::string& sid, const uint8_t* bgra, int w, int h, int stride) {
    if (!wsPtr || !wsPtr->connected.load() || sid.empty()) return;
    std::vector<uint8_t> jpeg;
    if (!vitrine_posix_jpeg::encodePixelBufferToJpeg(bgra, w, h, stride, 4, true, quality.load(), jpeg)) return;

    uint8_t sidLen = static_cast<uint8_t>(std::min<size_t>(200, sid.size()));
    std::vector<uint8_t> pkt;
    pkt.reserve(9 + sidLen + jpeg.size());
    pkt.push_back('V'); pkt.push_back('M'); pkt.push_back('F'); pkt.push_back('1');
    pkt.push_back(sidLen);
    pkt.insert(pkt.end(), sid.data(), sid.data() + sidLen);
    pkt.push_back(static_cast<uint8_t>((w >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(w & 0xFF));
    pkt.push_back(static_cast<uint8_t>((h >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(h & 0xFF));
    pkt.insert(pkt.end(), jpeg.begin(), jpeg.end());
    wsPtr->sendBinary(pkt.data(), pkt.size());
  }

  void sendJpegPkt(const std::string& sid, const uint8_t* jpegData, size_t jpegLen, int w, int h) {
    if (!wsPtr || !wsPtr->connected.load() || !jpegData || jpegLen == 0) return;
    uint8_t sidLen = static_cast<uint8_t>(std::min<size_t>(200, sid.size()));
    std::vector<uint8_t> pkt;
    pkt.reserve(9 + sidLen + jpegLen);
    pkt.push_back('V'); pkt.push_back('M'); pkt.push_back('F'); pkt.push_back('1');
    pkt.push_back(sidLen);
    pkt.insert(pkt.end(), sid.data(), sid.data() + sidLen);
    pkt.push_back(static_cast<uint8_t>((w >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(w & 0xFF));
    pkt.push_back(static_cast<uint8_t>((h >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(h & 0xFF));
    pkt.insert(pkt.end(), jpegData, jpegData + jpegLen);
    wsPtr->sendBinary(pkt.data(), pkt.size());
  }

 public:
  struct PosixVideoEncoderCap {
    std::string codec;        // "h264" | "vp9" | "av1"
    bool hw = false;
    std::string ffmpegEnc;
    std::string vaapiDevice;
    std::string ffmpegBin;
  };

  struct PosixVideoDecoderCap {
    std::string codec;        // "h264" | "vp9" | "av1"
    bool hw = false;
    std::string ffmpegDec;
    std::string ffmpegBin;
  };

  static std::vector<PosixVideoEncoderCap> probeVideoEncoders(const std::string& baseDir = "", bool forceReprobe = false) {
    static std::mutex probeMtx;
    static bool probed = false;
    static std::string cachedFfBin;
    static std::vector<PosixVideoEncoderCap> cached;
    std::lock_guard<std::mutex> lk(probeMtx);
#ifdef __APPLE__
    (void)baseDir;
    (void)forceReprobe;
    if (!probed) {
      probed = true;
      cached.push_back({"h264", true, "videotoolbox", "", ""});
    }
    return cached;
#else
    std::string ffBin;
    if (!baseDir.empty()) {
      std::string packFf = baseDir + "/codecs/ffmpeg";
      if (::access(packFf.c_str(), X_OK) == 0) ffBin = packFf;
    }
    if (ffBin.empty()) ffBin = findBinaryInPath({"ffmpeg"});
    if (probed && !forceReprobe && (!cachedFfBin.empty() || ffBin.empty())) {
      return cached;
    }
    cached.clear();
    cachedFfBin = ffBin;
    if (ffBin.empty()) return cached;

    auto runCapture = [](const std::vector<std::string>& args, int timeoutMs) -> std::pair<int, std::string> {
      int pOut[2]{-1, -1};
      if (::pipe(pOut) != 0) return {-1, ""};
      setFdCloexec(pOut[0]); setFdCloexec(pOut[1]);
      pid_t pid = ::fork();
      if (pid == 0) {
        ::dup2(pOut[1], STDOUT_FILENO);
        int dn = ::open("/dev/null", O_RDWR);
        if (dn >= 0) ::dup2(dn, STDERR_FILENO);
        closeAllFdsFrom(STDERR_FILENO + 1);
        std::vector<char*> argv;
        for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        ::execv(argv[0], argv.data());
        ::_exit(127);
      }
      ::close(pOut[1]);
      if (pid < 0) { ::close(pOut[0]); return {-1, ""}; }
      std::string out;
      char buf[4096];
      auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
      while (std::chrono::steady_clock::now() < deadline) {
        struct pollfd pfd{pOut[0], POLLIN | POLLHUP | POLLERR, 0};
        int pr = ::poll(&pfd, 1, 100);
        if (pr > 0 && (pfd.revents & POLLIN)) {
          ssize_t n = ::read(pOut[0], buf, sizeof(buf));
          if (n <= 0) break;
          if (out.size() < 262144) out.append(buf, static_cast<size_t>(n));
        } else if (pr > 0 && (pfd.revents & (POLLHUP | POLLERR))) {
          break;
        }
      }
      ::close(pOut[0]);
      int status = 0;
      pid_t wr = 0;
      auto waitEnd = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
      do {
        wr = ::waitpid(pid, &status, WNOHANG);
        if (wr == pid || (wr < 0 && errno != EINTR)) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
      } while (std::chrono::steady_clock::now() < waitEnd);
      if (wr == 0) {
        ::kill(pid, SIGKILL);
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        return {-1, out};
      }
      if (wr < 0) return {-1, out};
      return {(WIFEXITED(status) ? WEXITSTATUS(status) : -1), out};
    };

    auto encRes = runCapture({ffBin, "-hide_banner", "-encoders"}, 4000);
    if (encRes.first != 0) return cached;
    probed = true;
    auto hasEnc = [&](const char* name) {
      return encRes.second.find(std::string(" ") + name + " ") != std::string::npos;
    };

    std::string vaapiDev;
    for (int i = 128; i <= 135; ++i) {
      std::string cand = "/dev/dri/renderD" + std::to_string(i);
      if (::access(cand.c_str(), R_OK | W_OK) == 0) {
        vaapiDev = cand;
        break;
      }
    }
    bool hasNvidiaDev = (::access("/dev/nvidia0", R_OK | W_OK) == 0);
    long cpuCores = ::sysconf(_SC_NPROCESSORS_ONLN);
    if (cpuCores < 1) cpuCores = 1;

    auto testHwEnc = [&](const char* enc, bool isVaapi) -> bool {
      std::vector<std::string> a = {ffBin, "-hide_banner", "-loglevel", "error"};
      if (isVaapi && !vaapiDev.empty()) {
        a.push_back("-vaapi_device");
        a.push_back(vaapiDev);
      }
      a.insert(a.end(), {"-f", "lavfi", "-i", "color=c=black:s=64x64:d=0.1", "-frames:v", "1"});
      if (isVaapi) {
        a.insert(a.end(), {"-vf", "format=nv12,hwupload"});
      } else {
        a.insert(a.end(), {"-pix_fmt", "yuv420p"});
      }
      a.insert(a.end(), {"-c:v", enc, "-f", "null", "-"});
      return runCapture(a, 3500).first == 0;
    };

    struct Spec { const char* codec; const char* enc; bool hw; bool vaapi; bool nv; };
    const Spec specs[] = {
        {"h264", "h264_nvenc", true, false, true},
        {"h264", "h264_vaapi", true, true, false},
        {"h264", "h264_qsv", true, false, false},
        {"h264", "libx264", false, false, false},
        {"vp9", "vp9_vaapi", true, true, false},
        {"vp9", "vp9_qsv", true, false, false},
        {"vp9", "libvpx-vp9", false, false, false},
        {"av1", "av1_nvenc", true, false, true},
        {"av1", "av1_vaapi", true, true, false},
        {"av1", "av1_qsv", true, false, false},
        {"av1", "libsvtav1", false, false, false},
    };
    for (const auto& s : specs) {
      if (!hasEnc(s.enc)) continue;
      if (std::string(s.enc) == "libsvtav1" && cpuCores < 4) continue;
      if (s.hw) {
        if (s.nv && !hasNvidiaDev) continue;
        if (s.vaapi && vaapiDev.empty()) continue;
        if (!s.nv && !s.vaapi && vaapiDev.empty()) continue;
        if (!testHwEnc(s.enc, s.vaapi)) continue;
      }
      cached.push_back({s.codec, s.hw, s.enc, s.vaapi ? vaapiDev : "", ffBin});
    }
    return cached;
#endif
  }

  static std::vector<PosixVideoDecoderCap> probeVideoDecoders(const std::string& baseDir = "", bool forceReprobe = false) {
    static std::mutex decProbeMtx;
    static bool probed = false;
    static std::string cachedFfBin;
    static std::vector<PosixVideoDecoderCap> cached;
    std::lock_guard<std::mutex> lk(decProbeMtx);
#ifdef __APPLE__
    (void)baseDir;
    (void)forceReprobe;
    if (!probed) {
      probed = true;
      cached.push_back({"h264", true, "videotoolbox", ""});
    }
    return cached;
#else
    std::string ffBin;
    if (!baseDir.empty()) {
      std::string packFf = baseDir + "/codecs/ffmpeg";
      if (::access(packFf.c_str(), X_OK) == 0) ffBin = packFf;
    }
    if (ffBin.empty()) ffBin = findBinaryInPath({"ffmpeg"});
    if (probed && !forceReprobe && (!cachedFfBin.empty() || ffBin.empty())) {
      return cached;
    }
    cached.clear();
    cachedFfBin = ffBin;
    if (ffBin.empty()) return cached;

    auto runCap = [](const std::vector<std::string>& args, int timeoutMs) -> std::pair<int, std::string> {
      int pOut[2]{-1, -1};
      if (::pipe(pOut) != 0) return {-1, ""};
      setFdCloexec(pOut[0]); setFdCloexec(pOut[1]);
      pid_t pid = ::fork();
      if (pid == 0) {
        ::dup2(pOut[1], STDOUT_FILENO);
        int dn = ::open("/dev/null", O_RDWR);
        if (dn >= 0) ::dup2(dn, STDERR_FILENO);
        closeAllFdsFrom(STDERR_FILENO + 1);
        std::vector<char*> argv;
        for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        ::execv(argv[0], argv.data());
        ::_exit(127);
      }
      ::close(pOut[1]);
      if (pid < 0) { ::close(pOut[0]); return {-1, ""}; }
      std::string out;
      char buf[4096];
      auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
      while (std::chrono::steady_clock::now() < deadline) {
        struct pollfd pfd{pOut[0], POLLIN | POLLHUP | POLLERR, 0};
        int pr = ::poll(&pfd, 1, 100);
        if (pr > 0 && (pfd.revents & POLLIN)) {
          ssize_t n = ::read(pOut[0], buf, sizeof(buf));
          if (n <= 0) break;
          if (out.size() < 262144) out.append(buf, static_cast<size_t>(n));
        } else if (pr > 0 && (pfd.revents & (POLLHUP | POLLERR))) {
          break;
        }
      }
      ::close(pOut[0]);
      int status = 0;
      pid_t wr = 0;
      auto waitEnd = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
      do {
        wr = ::waitpid(pid, &status, WNOHANG);
        if (wr == pid || (wr < 0 && errno != EINTR)) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
      } while (std::chrono::steady_clock::now() < waitEnd);
      if (wr == 0) {
        ::kill(pid, SIGKILL);
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        return {-1, out};
      }
      if (wr < 0) return {-1, out};
      return {(WIFEXITED(status) ? WEXITSTATUS(status) : -1), out};
    };

    auto decRes = runCap({ffBin, "-hide_banner", "-decoders"}, 4000);
    if (decRes.first != 0) return cached;
    probed = true;

    std::vector<std::string> decNames;
    {
      std::istringstream iss(decRes.second);
      std::string ln;
      bool afterSep = false;
      while (std::getline(iss, ln)) {
        if (!afterSep) {
          if (ln.find("------") != std::string::npos) afterSep = true;
          continue;
        }
        std::istringstream lss(ln);
        std::string flags, name;
        if (lss >> flags >> name) {
          if (!flags.empty() && flags[0] == 'V') decNames.push_back(name);
        }
      }
    }
    auto hasDec = [&](const char* name) {
      for (const auto& d : decNames) {
        if (d == name) return true;
      }
      return false;
    };

    auto hwRes = runCap({ffBin, "-hide_banner", "-hwaccels"}, 3000);
    auto hasHwAccel = [&](const char* name) {
      if (hwRes.first != 0) return false;
      std::istringstream iss(hwRes.second);
      std::string ln;
      while (std::getline(iss, ln)) {
        if (toLowerAscii(trimStr(ln)) == name) return true;
      }
      return false;
    };

    std::string vaapiDev;
    for (int i = 128; i <= 135; ++i) {
      std::string cand = "/dev/dri/renderD" + std::to_string(i);
      if (::access(cand.c_str(), R_OK | W_OK) == 0) {
        vaapiDev = cand;
        break;
      }
    }
    bool hasNvidiaDev = (::access("/dev/nvidia0", R_OK | W_OK) == 0);
    bool hasVaapi = !vaapiDev.empty() && hasHwAccel("vaapi");
    bool hasNvdec = hasNvidiaDev && (hasHwAccel("nvdec") || hasHwAccel("cuda"));

    // Only H.264, VP9, AV1 decoders (strictly NO HEVC/H.265 and NO VP8)
    bool addedH264Cuvid = false;
    if (hasNvidiaDev && hasDec("h264_cuvid")) {
      cached.push_back({"h264", true, "h264_cuvid", ffBin});
      addedH264Cuvid = true;
    }
    if (hasNvdec && !addedH264Cuvid && hasDec("h264")) {
      cached.push_back({"h264", true, "h264_nvdec", ffBin});
    }
    if (hasVaapi && hasDec("h264")) {
      cached.push_back({"h264", true, "h264_vaapi", ffBin});
    }
    if (!vaapiDev.empty() && hasDec("h264_qsv")) {
      cached.push_back({"h264", true, "h264_qsv", ffBin});
    }
    if (hasDec("h264_v4l2m2m")) {
      cached.push_back({"h264", true, "h264_v4l2m2m", ffBin});
    }
    if (hasDec("h264")) {
      cached.push_back({"h264", false, "h264", ffBin});
    } else if (hasDec("libopenh264")) {
      cached.push_back({"h264", false, "libopenh264", ffBin});
    }

    bool addedVp9Cuvid = false;
    if (hasNvidiaDev && hasDec("vp9_cuvid")) {
      cached.push_back({"vp9", true, "vp9_cuvid", ffBin});
      addedVp9Cuvid = true;
    }
    if (hasNvdec && !addedVp9Cuvid && (hasDec("vp9") || hasDec("libvpx-vp9"))) {
      cached.push_back({"vp9", true, "vp9_nvdec", ffBin});
    }
    if (hasVaapi && (hasDec("vp9") || hasDec("libvpx-vp9"))) {
      cached.push_back({"vp9", true, "vp9_vaapi", ffBin});
    }
    if (!vaapiDev.empty() && hasDec("vp9_qsv")) {
      cached.push_back({"vp9", true, "vp9_qsv", ffBin});
    }
    if (hasDec("vp9_v4l2m2m")) {
      cached.push_back({"vp9", true, "vp9_v4l2m2m", ffBin});
    }
    if (hasDec("vp9")) {
      cached.push_back({"vp9", false, "vp9", ffBin});
    } else if (hasDec("libvpx-vp9")) {
      cached.push_back({"vp9", false, "libvpx-vp9", ffBin});
    }

    bool addedAv1Cuvid = false;
    if (hasNvidiaDev && hasDec("av1_cuvid")) {
      cached.push_back({"av1", true, "av1_cuvid", ffBin});
      addedAv1Cuvid = true;
    }
    if (hasNvdec && !addedAv1Cuvid && (hasDec("av1") || hasDec("libdav1d") || hasDec("libaom-av1"))) {
      cached.push_back({"av1", true, "av1_nvdec", ffBin});
    }
    if (hasVaapi && (hasDec("av1") || hasDec("libdav1d") || hasDec("libaom-av1"))) {
      cached.push_back({"av1", true, "av1_vaapi", ffBin});
    }
    if (!vaapiDev.empty() && hasDec("av1_qsv")) {
      cached.push_back({"av1", true, "av1_qsv", ffBin});
    }
    if (hasDec("libdav1d")) {
      cached.push_back({"av1", false, "libdav1d", ffBin});
    } else if (hasDec("av1")) {
      cached.push_back({"av1", false, "av1", ffBin});
    } else if (hasDec("libaom-av1")) {
      cached.push_back({"av1", false, "libaom-av1", ffBin});
    }

    return cached;
#endif
  }

 private:
  void sendVideoPkt(
      const std::string& sid,
      uint8_t codecId,
      const uint8_t* frameData,
      size_t frameLen,
      int w,
      int h,
      bool isKey,
      bool isHw,
      uint32_t tsMs) {
    if (!wsPtr || !wsPtr->connected.load() || !frameData || frameLen == 0 || sid.empty()) return;
    uint8_t sidLen = static_cast<uint8_t>(std::min<size_t>(200, sid.size()));
    std::vector<uint8_t> pkt;
    pkt.reserve(15 + sidLen + frameLen);
    pkt.push_back('V'); pkt.push_back('M'); pkt.push_back('F'); pkt.push_back('2');
    pkt.push_back(sidLen);
    pkt.insert(pkt.end(), sid.data(), sid.data() + sidLen);
    pkt.push_back(codecId);  // 1=H.264, 2=VP9, 3=AV1
    pkt.push_back(static_cast<uint8_t>((isKey ? 0x01 : 0x00) | (isHw ? 0x02 : 0x00)));
    pkt.push_back(static_cast<uint8_t>((w >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(w & 0xFF));
    pkt.push_back(static_cast<uint8_t>((h >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(h & 0xFF));
    pkt.push_back(static_cast<uint8_t>((tsMs >> 24) & 0xFF));
    pkt.push_back(static_cast<uint8_t>((tsMs >> 16) & 0xFF));
    pkt.push_back(static_cast<uint8_t>((tsMs >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(tsMs & 0xFF));
    pkt.insert(pkt.end(), frameData, frameData + frameLen);
    wsPtr->sendBinary(pkt.data(), pkt.size());
  }

  void sendH264Pkt(
      const std::string& sid,
      const uint8_t* annexBData,
      size_t annexBLen,
      int w,
      int h,
      bool isKey,
      uint32_t tsMs) {
    sendVideoPkt(sid, 1, annexBData, annexBLen, w, h, isKey, false, tsMs);
  }

#ifndef __APPLE__
  // Runtime ffmpeg child-process multi-codec encoder (H.264 / VP9 / AV1) with Intel/AMD/NVIDIA HW accel
  struct PosixFfmpegH264Pipe {
    pid_t pid = -1;
    int inFd = -1;
    int outFd = -1;
    int width = 0;
    int height = 0;
    int fps = 12;
    int codecId = 1;
    bool activeHw = false;
    std::atomic<bool> failed{false};
    std::atomic<bool> stopReader{false};
    std::thread readerThread;
    std::vector<uint8_t> rgbScratch;

    ~PosixFfmpegH264Pipe() { close(); }

    static bool containsStartCodeAt(const std::vector<uint8_t>& b, size_t pos, size_t& scLen) {
      if (pos + 3 < b.size() && b[pos] == 0 && b[pos + 1] == 0 && b[pos + 2] == 0 && b[pos + 3] == 1) {
        scLen = 4;
        return true;
      }
      if (pos + 2 < b.size() && b[pos] == 0 && b[pos + 1] == 0 && b[pos + 2] == 1) {
        scLen = 3;
        return true;
      }
      return false;
    }

    template <typename SendFn>
    bool ensureStarted(int w, int h, int targetFps, bool forceReset, SendFn&& onAu, int reqCodecId = 1) {
      w = (w + 1) & ~1;
      h = (h + 1) & ~1;
      if (w < 16 || h < 16) return false;
      targetFps = std::max(2, std::min(60, targetFps));
      if (!forceReset && !failed.load() && pid > 0 && inFd >= 0 && width == w && height == h && fps == targetFps && codecId == reqCodecId) {
        return true;
      }
      close();
      const char* reqName = posixCodecIdToName(reqCodecId);
      std::string chosenEnc = (reqCodecId == 1) ? "libx264" : (reqCodecId == 2) ? "libvpx-vp9" : "libsvtav1";
      std::string vaapiDev;
      std::string ff;
      bool chosenHw = false;
      auto probed = probeVideoEncoders();
      bool foundMatch = false;
      for (const auto& e : probed) {
        if (e.codec == reqName) {
          chosenEnc = e.ffmpegEnc;
          vaapiDev = e.vaapiDevice;
          ff = e.ffmpegBin;
          chosenHw = e.hw;
          foundMatch = true;
          break;
        }
      }
      if (!foundMatch && reqCodecId != 1) {
        failed.store(true);
        return false;
      }
      if (ff.empty()) {
        ff = findBinaryInPath({"ffmpeg"});
      }
      if (ff.empty()) {
        failed.store(true);
        return false;
      }

      int pIn[2]{-1, -1};
      int pOut[2]{-1, -1};
      if (::pipe(pIn) != 0 || ::pipe(pOut) != 0) {
        if (pIn[0] >= 0) { ::close(pIn[0]); ::close(pIn[1]); }
        if (pOut[0] >= 0) { ::close(pOut[0]); ::close(pOut[1]); }
        failed.store(true);
        return false;
      }
      setFdCloexec(pIn[0]); setFdCloexec(pIn[1]);
      setFdCloexec(pOut[0]); setFdCloexec(pOut[1]);

      std::string sizeStr = std::to_string(w) + "x" + std::to_string(h);
      std::string fpsStr = std::to_string(targetFps);
      int gop = std::max(60, std::min(450, targetFps * 15));
      std::string gopStr = std::to_string(gop);
      std::string x264Params = "aud=1:keyint=" + gopStr + ":min-keyint=" + gopStr + ":scenecut=0:repeat-headers=1:annexb=1";
      bool isIvf = (reqCodecId == 2 || reqCodecId == 3);

      std::vector<std::string> ffArgs;
      ffArgs.push_back(ff);
      ffArgs.push_back("-loglevel"); ffArgs.push_back("error");
      if (!vaapiDev.empty()) {
        ffArgs.push_back("-vaapi_device"); ffArgs.push_back(vaapiDev);
      }
      ffArgs.insert(ffArgs.end(), {
          "-f", "rawvideo", "-pix_fmt", "bgra",
          "-s", sizeStr, "-r", fpsStr, "-i", "pipe:0"});
      if (!vaapiDev.empty()) {
        ffArgs.insert(ffArgs.end(), {"-vf", "format=nv12,hwupload"});
      }
      ffArgs.push_back("-c:v"); ffArgs.push_back(chosenEnc);
      if (chosenEnc == "libx264") {
        ffArgs.insert(ffArgs.end(), {
            "-preset", "ultrafast", "-tune", "zerolatency",
            "-profile:v", "main", "-pix_fmt", "yuv420p",
            "-b:v", "2200k", "-maxrate", "4800k", "-bufsize", "4400k",
            "-x264-params", x264Params});
      } else if (chosenEnc == "h264_nvenc" || chosenEnc == "av1_nvenc") {
        ffArgs.insert(ffArgs.end(), {"-preset", "p2", "-tune", "ull", "-rc", "vbr", "-b:v", "2200k", "-maxrate", "4800k", "-g", gopStr});
        if (chosenEnc == "h264_nvenc") {
          ffArgs.insert(ffArgs.end(), {"-bsf:v", "h264_metadata=aud=insert"});
        }
      } else if (chosenEnc == "h264_vaapi" || chosenEnc == "vp9_vaapi" || chosenEnc == "av1_vaapi") {
        ffArgs.insert(ffArgs.end(), {"-b:v", "2200k", "-maxrate", "4800k", "-g", gopStr});
        if (chosenEnc == "h264_vaapi") {
          ffArgs.insert(ffArgs.end(), {"-bsf:v", "h264_metadata=aud=insert"});
        }
      } else if (chosenEnc == "h264_qsv" || chosenEnc == "vp9_qsv" || chosenEnc == "av1_qsv") {
        ffArgs.insert(ffArgs.end(), {"-look_ahead", "0", "-b:v", "2200k", "-maxrate", "4800k", "-g", gopStr});
        if (chosenEnc == "h264_qsv") {
          ffArgs.insert(ffArgs.end(), {"-bsf:v", "h264_metadata=aud=insert"});
        }
      } else if (chosenEnc == "libvpx-vp9") {
        ffArgs.insert(ffArgs.end(), {"-pix_fmt", "yuv420p", "-deadline", "realtime", "-cpu-used", "8", "-row-mt", "1", "-b:v", "1800k", "-g", gopStr});
      } else if (chosenEnc == "libsvtav1") {
        ffArgs.insert(ffArgs.end(), {"-pix_fmt", "yuv420p", "-preset", "10", "-b:v", "1500k", "-g", gopStr});
      }
      ffArgs.insert(ffArgs.end(), {"-f", isIvf ? "ivf" : "h264", "pipe:1"});

      pid_t cpid = ::fork();
      if (cpid == 0) {
        ::dup2(pIn[0], STDIN_FILENO);
        ::dup2(pOut[1], STDOUT_FILENO);
        int dn = ::open("/dev/null", O_RDWR);
        if (dn >= 0) ::dup2(dn, STDERR_FILENO);
        closeAllFdsFrom(STDERR_FILENO + 1);
        std::vector<char*> argv;
        for (const auto& a : ffArgs) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        ::execv(ff.c_str(), argv.data());
        ::_exit(127);
      }
      ::close(pIn[0]);
      ::close(pOut[1]);
      if (cpid < 0) {
        ::close(pIn[1]);
        ::close(pOut[0]);
        failed.store(true);
        return false;
      }
      pid = cpid;
      inFd = pIn[1];
      outFd = pOut[0];
      width = w;
      height = h;
      fps = targetFps;
      codecId = reqCodecId;
      activeHw = chosenHw;
      failed.store(false);
      stopReader.store(false);

      int captureW = w;
      int captureH = h;
      int capCodecId = reqCodecId;
      bool capHw = chosenHw;
      int capGop = gop;
      int readFd = outFd;
      auto callback = std::move(onAu);
      auto tStart = std::chrono::steady_clock::now();
      readerThread = std::thread([this, readFd, captureW, captureH, capCodecId, capHw, capGop, isIvf, tStart, callback]() {
        std::vector<uint8_t> buf;
        buf.reserve(256 * 1024);
        uint8_t chunk[32768];
        bool seenFirstAud = false;
        bool ivfHeaderRead = false;
        uint64_t ivfFrameIdx = 0;
        while (!stopReader.load()) {
          struct pollfd pfd{readFd, POLLIN | POLLHUP | POLLERR, 0};
          int pr = ::poll(&pfd, 1, 100);
          if (pr < 0) {
            if (errno == EINTR) continue;
            break;
          }
          if (pr == 0) continue;
          if (pfd.revents & POLLIN) {
            ssize_t n = ::read(readFd, chunk, sizeof(chunk));
            if (n == 0) break;
            if (n < 0) {
              if (errno == EINTR || errno == EAGAIN) continue;
              break;
            }
            if (buf.size() + static_cast<size_t>(n) > 16u * 1024u * 1024u) {
              failed.store(true);
              break;
            }
            buf.insert(buf.end(), chunk, chunk + n);

            if (isIvf) {
              if (!ivfHeaderRead) {
                if (buf.size() < 32) continue;
                buf.erase(buf.begin(), buf.begin() + 32);
                ivfHeaderRead = true;
              }
              while (buf.size() >= 12) {
                uint32_t fLen = static_cast<uint32_t>(buf[0]) |
                                (static_cast<uint32_t>(buf[1]) << 8) |
                                (static_cast<uint32_t>(buf[2]) << 16) |
                                (static_cast<uint32_t>(buf[3]) << 24);
                if (fLen > 8u * 1024u * 1024u) { failed.store(true); break; }
                if (buf.size() < 12u + fLen) break;
                const uint8_t* payload = buf.data() + 12;
                bool isKey = (ivfFrameIdx == 0) || (capGop > 0 && (ivfFrameIdx % static_cast<uint64_t>(capGop) == 0));
                if (capCodecId == 2 && fLen > 0 && (payload[0] & 0xC0) == 0x80) {
                  // VP9 uncompressed header: bit 2 = frame_type (0 == keyframe) for profiles 0-2
                  isKey = ((payload[0] & 0x04) == 0);
                }
                uint32_t tsMs = static_cast<uint32_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - tStart).count());
                callback(static_cast<uint8_t>(capCodecId), payload, fLen, captureW, captureH, isKey, capHw, tsMs);
                ivfFrameIdx++;
                buf.erase(buf.begin(), buf.begin() + static_cast<ptrdiff_t>(12u + fLen));
              }
              continue;
            }

            // Split H.264 Annex-B on AUD (00 00 00 01 09) boundaries so complete AUs are emitted cleanly
            size_t searchFrom = 0;
            while (buf.size() >= 6) {
              size_t scLen = 0;
              size_t audPos = std::string::npos;
              for (size_t i = searchFrom; i + 4 < buf.size(); ++i) {
                if (containsStartCodeAt(buf, i, scLen) && i + scLen < buf.size()) {
                  uint8_t nalType = buf[i + scLen] & 0x1F;
                  if (nalType == 9) {
                    audPos = i;
                    break;
                  }
                }
              }
              if (audPos == std::string::npos) break;
              if (!seenFirstAud) {
                if (audPos > 0) buf.erase(buf.begin(), buf.begin() + static_cast<ptrdiff_t>(audPos));
                seenFirstAud = true;
                searchFrom = 4;
                continue;
              }
              if (audPos > 0) {
                bool isKey = false;
                for (size_t j = 0; j + 4 < audPos; ++j) {
                  size_t jsc = 0;
                  if (containsStartCodeAt(buf, j, jsc) && j + jsc < audPos) {
                    if ((buf[j + jsc] & 0x1F) == 5) {
                      isKey = true;
                      break;
                    }
                  }
                }
                uint32_t tsMs = static_cast<uint32_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - tStart).count());
                callback(1, buf.data(), audPos, captureW, captureH, isKey, capHw, tsMs);
                buf.erase(buf.begin(), buf.begin() + static_cast<ptrdiff_t>(audPos));
                searchFrom = 4;
              } else {
                searchFrom = 4;
              }
            }
          } else if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
            break;
          }
        }
        failed.store(true);
      });
      return true;
    }

    bool writeBgraFrame(const uint8_t* bgra, int w, int h, int stride) {
      if (inFd < 0 || failed.load() || !bgra || w != width || h != height) return false;
      const size_t rowBytes = static_cast<size_t>(w) * 4u;
      if (stride == static_cast<int>(rowBytes)) {
        return writeFdAll(inFd, reinterpret_cast<const char*>(bgra), rowBytes * static_cast<size_t>(h));
      }
      rgbScratch.resize(rowBytes * static_cast<size_t>(h));
      for (int y = 0; y < h; ++y) {
        std::memcpy(rgbScratch.data() + static_cast<size_t>(y) * rowBytes,
                    bgra + static_cast<size_t>(y) * static_cast<size_t>(stride),
                    rowBytes);
      }
      return writeFdAll(inFd, reinterpret_cast<const char*>(rgbScratch.data()), rgbScratch.size());
    }

    void close() {
      stopReader.store(true);
      if (inFd >= 0) {
        ::close(inFd);
        inFd = -1;
      }
      if (pid > 0) {
        ::kill(pid, SIGTERM);
        waitOrKillChild(pid, 400, false);
        pid = -1;
      }
      if (readerThread.joinable()) {
        readerThread.join();
      }
      if (outFd >= 0) {
        ::close(outFd);
        outFd = -1;
      }
      width = 0;
      height = 0;
    }
  };
#endif

#ifdef __APPLE__
  static bool parseJpegSofDimensions(const uint8_t* data, size_t len, int& outW, int& outH) {
    size_t i = 2;
    if (len < 12 || data[0] != 0xFF || data[1] != 0xD8) return false;
    while (i + 9 < len) {
      if (data[i] != 0xFF) { i++; continue; }
      uint8_t marker = data[i + 1];
      if (marker == 0xD9 || marker == 0xDA) break;
      if (marker == 0x00 || (marker >= 0xD0 && marker <= 0xD8)) { i += 2; continue; }
      if (i + 4 > len) break;
      uint16_t segLen = static_cast<uint16_t>((data[i + 2] << 8) | data[i + 3]);
      if (segLen < 2 || i + 2 + segLen > len) break;
      if ((marker == 0xC0 || marker == 0xC1 || marker == 0xC2) && i + 9 < len) {
        outH = (data[i + 5] << 8) | data[i + 6];
        outW = (data[i + 7] << 8) | data[i + 8];
        return outW > 0 && outH > 0;
      }
      i += 2 + segLen;
    }
    return false;
  }

  static std::string findMacHelperBinary() {
    char exeBuf[PATH_MAX] = {0};
    uint32_t sz = sizeof(exeBuf);
    if (_NSGetExecutablePath(exeBuf, &sz) == 0) {
      char real[PATH_MAX] = {0};
      if (::realpath(exeBuf, real)) {
        std::string dir(real);
        size_t sl = dir.rfind('/');
        if (sl != std::string::npos) {
          std::string cand = dir.substr(0, sl) + "/VitrineHelper";
          if (fileExists(cand)) return cand;
        }
      }
    }
    if (fileExists("/Library/Application Support/vitrineagent/VitrineHelper")) {
      return "/Library/Application Support/vitrineagent/VitrineHelper";
    }
    return "";
  }

  struct MacDisplayMeta {
    CGDirectDisplayID id = 0;
    CGRect bounds{};
    int pxW = 0;
    int pxH = 0;
    bool primary = false;
    std::string name;
  };

  static std::vector<MacDisplayMeta> enumerateMacDisplays() {
    std::vector<MacDisplayMeta> out;
    CGDirectDisplayID ids[16]{};
    uint32_t cnt = 0;
    if (CGGetActiveDisplayList(16, ids, &cnt) != kCGErrorSuccess || cnt == 0) {
      CGDirectDisplayID m = CGMainDisplayID();
      MacDisplayMeta d;
      d.id = m;
      d.bounds = CGDisplayBounds(m);
      d.pxW = static_cast<int>(std::max<size_t>(1, CGDisplayPixelsWide(m)));
      d.pxH = static_cast<int>(std::max<size_t>(1, CGDisplayPixelsHigh(m)));
      d.primary = true;
      d.name = "Main Display";
      out.push_back(d);
      return out;
    }
    for (uint32_t i = 0; i < cnt; ++i) {
      CGDirectDisplayID did = ids[i];
      MacDisplayMeta d;
      d.id = did;
      d.bounds = CGDisplayBounds(did);
      d.pxW = static_cast<int>(std::max<size_t>(1, CGDisplayPixelsWide(did)));
      d.pxH = static_cast<int>(std::max<size_t>(1, CGDisplayPixelsHigh(did)));
      d.primary = (CGDisplayIsMain(did) != 0);
      out.push_back(d);
    }
    std::sort(out.begin(), out.end(), [](const MacDisplayMeta& a, const MacDisplayMeta& b) {
      if (a.primary != b.primary) return a.primary > b.primary;
      if (a.bounds.origin.x != b.bounds.origin.x) return a.bounds.origin.x < b.bounds.origin.x;
      if (a.bounds.origin.y != b.bounds.origin.y) return a.bounds.origin.y < b.bounds.origin.y;
      return a.id < b.id;
    });
    for (size_t i = 0; i < out.size(); ++i) {
      out[i].name = out[i].primary ? ("Display " + std::to_string(i + 1) + " (Primary)") : ("Display " + std::to_string(i + 1));
    }
    return out;
  }

  static std::string buildMacDisplaysJson(const std::vector<MacDisplayMeta>& disps) {
    std::ostringstream oss;
    oss << "[";
    for (size_t i = 0; i < disps.size(); ++i) {
      if (i > 0) oss << ",";
      oss << "{\"index\":" << i
          << ",\"name\":\"" << jsonEscape(disps[i].name)
          << "\",\"width\":" << disps[i].pxW
          << ",\"height\":" << disps[i].pxH
          << ",\"left\":" << static_cast<int>(disps[i].bounds.origin.x)
          << ",\"top\":" << static_cast<int>(disps[i].bounds.origin.y)
          << ",\"primary\":" << (disps[i].primary ? "true" : "false") << "}";
    }
    oss << "]";
    return oss.str();
  }

  static bool mapDomKeyToMacKeyCode(const std::string& key, CGKeyCode& outCode) {
    if (key == "Enter") { outCode = 0x24; return true; }
    if (key == "Tab") { outCode = 0x30; return true; }
    if (key == " ") { outCode = 0x31; return true; }
    if (key == "Backspace") { outCode = 0x33; return true; }
    if (key == "Escape") { outCode = 0x35; return true; }
    if (key == "Delete") { outCode = 0x75; return true; }
    if (key == "Insert") { outCode = 0x72; return true; }
    if (key == "Home") { outCode = 0x73; return true; }
    if (key == "End") { outCode = 0x77; return true; }
    if (key == "PageUp") { outCode = 0x74; return true; }
    if (key == "PageDown") { outCode = 0x79; return true; }
    if (key == "CapsLock") { outCode = 0x39; return true; }
    if (key == "PrintScreen") { outCode = 0x69; return true; }
    if (key == "ArrowLeft") { outCode = 0x7B; return true; }
    if (key == "ArrowRight") { outCode = 0x7C; return true; }
    if (key == "ArrowDown") { outCode = 0x7D; return true; }
    if (key == "ArrowUp") { outCode = 0x7E; return true; }
    if (key == "Shift") { outCode = 0x38; return true; }
    if (key == "Control") { outCode = 0x3B; return true; }
    if (key == "Alt") { outCode = 0x3A; return true; }
    if (key == "Meta" || key == "Super" || key == "Super_L") { outCode = 0x37; return true; }
    if (key == "F1") { outCode = 0x7A; return true; }
    if (key == "F2") { outCode = 0x78; return true; }
    if (key == "F3") { outCode = 0x63; return true; }
    if (key == "F4") { outCode = 0x76; return true; }
    if (key == "F5") { outCode = 0x60; return true; }
    if (key == "F6") { outCode = 0x61; return true; }
    if (key == "F7") { outCode = 0x62; return true; }
    if (key == "F8") { outCode = 0x64; return true; }
    if (key == "F9") { outCode = 0x65; return true; }
    if (key == "F10") { outCode = 0x6D; return true; }
    if (key == "F11") { outCode = 0x67; return true; }
    if (key == "F12") { outCode = 0x6F; return true; }
    if (key.size() == 1) {
      char c = static_cast<char>(std::tolower(static_cast<unsigned char>(key[0])));
      switch (c) {
        case 'a': outCode = 0x00; return true; case 's': outCode = 0x01; return true;
        case 'd': outCode = 0x02; return true; case 'f': outCode = 0x03; return true;
        case 'h': outCode = 0x04; return true; case 'g': outCode = 0x05; return true;
        case 'z': outCode = 0x06; return true; case 'x': outCode = 0x07; return true;
        case 'c': outCode = 0x08; return true; case 'v': outCode = 0x09; return true;
        case 'b': outCode = 0x0B; return true; case 'q': outCode = 0x0C; return true;
        case 'w': outCode = 0x0D; return true; case 'e': outCode = 0x0E; return true;
        case 'r': outCode = 0x0F; return true; case 'y': outCode = 0x10; return true;
        case 't': outCode = 0x11; return true; case '1': outCode = 0x12; return true;
        case '2': outCode = 0x13; return true; case '3': outCode = 0x14; return true;
        case '4': outCode = 0x15; return true; case '6': outCode = 0x16; return true;
        case '5': outCode = 0x17; return true; case '9': outCode = 0x19; return true;
        case '7': outCode = 0x1A; return true; case '8': outCode = 0x1C; return true;
        case '0': outCode = 0x1D; return true; case 'o': outCode = 0x1F; return true;
        case 'u': outCode = 0x20; return true; case 'i': outCode = 0x22; return true;
        case 'p': outCode = 0x23; return true; case 'l': outCode = 0x25; return true;
        case 'j': outCode = 0x26; return true; case 'k': outCode = 0x28; return true;
        case 'n': outCode = 0x2D; return true; case 'm': outCode = 0x2E; return true;
        case '-': outCode = 0x1B; return true; case '=': outCode = 0x18; return true;
        case '[': outCode = 0x21; return true; case ']': outCode = 0x1E; return true;
        case '\\': outCode = 0x2A; return true; case ';': outCode = 0x29; return true;
        case '\'': outCode = 0x27; return true; case ',': outCode = 0x2B; return true;
        case '.': outCode = 0x2F; return true; case '/': outCode = 0x2C; return true;
        case '`': outCode = 0x32; return true;
        default: break;
      }
    }
    return false;
  }

  static bool detectActiveMacConsoleUid(uid_t& outUid) {
    outUid = 0;
    struct stat st{};
    if (::stat("/dev/console", &st) == 0 && st.st_uid > 0) {
      outUid = st.st_uid;
      return true;
    }
    return false;
  }

  static void postMacKeyCombo(CGKeyCode kc, CGEventFlags flags) {
    if (CGEventRef kd = CGEventCreateKeyboardEvent(nullptr, kc, true)) {
      if (flags != 0) CGEventSetFlags(kd, flags);
      CGEventPost(kCGHIDEventTap, kd);
      CFRelease(kd);
    }
    if (CGEventRef ku = CGEventCreateKeyboardEvent(nullptr, kc, false)) {
      if (flags != 0) CGEventSetFlags(ku, flags);
      CGEventPost(kCGHIDEventTap, ku);
      CFRelease(ku);
    }
  }

  void injectMacOsInput(const InboundEv& ev, int fbW, int fbH, const CGRect* targetBounds = nullptr) {
    if (ev.kind == "clipboard_pull") {
      std::string out;
      uid_t cUid = 0;
      bool asConsole = (::geteuid() == 0) && detectActiveMacConsoleUid(cUid);
      std::string cmd = asConsole
          ? ("/bin/launchctl asuser " + std::to_string(static_cast<unsigned long>(cUid)) + " /usr/bin/pbpaste 2>/dev/null")
          : "/usr/bin/pbpaste 2>/dev/null";
      FILE* fp = ::popen(cmd.c_str(), "r");
      if (fp) {
        char buf[1024];
        while (size_t n = std::fread(buf, 1, sizeof(buf), fp)) {
          out.append(buf, n);
          if (out.size() >= 65536) { out.resize(65536); break; }
        }
        ::pclose(fp);
      }
      if (wsPtr && wsPtr->connected && !sessionId.empty()) {
        wsPtr->sendText("{\"type\":\"media_clipboard_data\",\"sessionId\":\"" + jsonEscape(sessionId) +
                        "\",\"text\":\"" + jsonEscape(out) + "\"}");
      }
      return;
    }
    if (ev.kind == "clipboard" && !ev.text.empty()) {
      int pfd[2]{-1, -1};
      if (::pipe(pfd) == 0) {
        setFdCloexec(pfd[0]);
        setFdCloexec(pfd[1]);
        uid_t cUid = 0;
        bool asConsole = (::geteuid() == 0) && detectActiveMacConsoleUid(cUid);
        std::string uidStr = asConsole ? std::to_string(static_cast<unsigned long>(cUid)) : "";
        pid_t pid = ::fork();
        if (pid == 0) {
          ::dup2(pfd[0], STDIN_FILENO);
          int dn = ::open("/dev/null", O_WRONLY);
          if (dn >= 0) {
            ::dup2(dn, STDOUT_FILENO);
            ::dup2(dn, STDERR_FILENO);
          }
          closeAllFdsFrom(STDERR_FILENO + 1);
          if (asConsole) {
            const char* argv[] = {"/bin/launchctl", "asuser", uidStr.c_str(), "/usr/bin/pbcopy", nullptr};
            ::execv("/bin/launchctl", const_cast<char* const*>(argv));
          } else {
            const char* argv[] = {"/usr/bin/pbcopy", nullptr};
            ::execv("/usr/bin/pbcopy", const_cast<char* const*>(argv));
          }
          ::_exit(127);
        }
        ::close(pfd[0]);
        if (pid > 0) {
          size_t off = 0;
          while (off < ev.text.size()) {
            ssize_t w = ::write(pfd[1], ev.text.data() + off, ev.text.size() - off);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) break;
            off += static_cast<size_t>(w);
          }
          ::close(pfd[1]);
          waitOrKillChild(pid, 1500, false);
        } else {
          ::close(pfd[1]);
        }
      }
      return;
    }

    if (ev.kind == "text_input" && !ev.text.empty()) {
      std::string chunk;
      auto flushChunk = [&]() {
        if (chunk.empty()) return;
        CFStringRef cfStr = CFStringCreateWithBytes(
            kCFAllocatorDefault,
            reinterpret_cast<const UInt8*>(chunk.data()),
            static_cast<CFIndex>(chunk.size()),
            kCFStringEncodingUTF8,
            false);
        chunk.clear();
        if (!cfStr) return;
        CFIndex len = CFStringGetLength(cfStr);
        for (CFIndex off = 0; off < len; off += 16) {
          CFIndex n = std::min<CFIndex>(16, len - off);
          UniChar ubuf[16]{};
          CFStringGetCharacters(cfStr, CFRangeMake(off, n), ubuf);
          if (CGEventRef kd = CGEventCreateKeyboardEvent(nullptr, 0, true)) {
            CGEventKeyboardSetUnicodeString(kd, static_cast<UniCharCount>(n), ubuf);
            CGEventPost(kCGHIDEventTap, kd);
            CFRelease(kd);
          }
          if (CGEventRef ku = CGEventCreateKeyboardEvent(nullptr, 0, false)) {
            CGEventKeyboardSetUnicodeString(ku, static_cast<UniCharCount>(n), ubuf);
            CGEventPost(kCGHIDEventTap, ku);
            CFRelease(ku);
          }
        }
        CFRelease(cfStr);
      };
      for (size_t i = 0; i < ev.text.size(); ++i) {
        char ch = ev.text[i];
        if (ch == '\r') {
          if (i + 1 < ev.text.size() && ev.text[i + 1] == '\n') ++i;
          flushChunk();
          postMacKeyCombo(0x24, 0);
        } else if (ch == '\n') {
          flushChunk();
          postMacKeyCombo(0x24, 0);
        } else if (ch == '\t') {
          flushChunk();
          postMacKeyCombo(0x30, 0);
        } else {
          chunk.push_back(ch);
        }
      }
      flushChunk();
      return;
    }

    if (ev.kind == "send_combo") {
      if (ev.text == "ctrl_alt_del") {
        postMacKeyCombo(0x35 /* Esc */, kCGEventFlagMaskCommand | kCGEventFlagMaskAlternate);
      } else if (ev.text == "win") {
        postMacKeyCombo(0x31 /* Space */, kCGEventFlagMaskCommand);
      } else if (ev.text == "alt_tab") {
        postMacKeyCombo(0x30 /* Tab */, kCGEventFlagMaskCommand);
      } else if (ev.text == "alt_f4") {
        postMacKeyCombo(0x0C /* Q */, kCGEventFlagMaskCommand);
      } else if (ev.text == "ctrl_shift_esc") {
        postMacKeyCombo(0x35 /* Esc */, kCGEventFlagMaskCommand | kCGEventFlagMaskAlternate);
      } else if (ev.text == "printscreen") {
        postMacKeyCombo(0x69 /* F13 */, 0);
      } else if (ev.text == "win_l") {
        postMacKeyCombo(0x0C /* Q */, kCGEventFlagMaskControl | kCGEventFlagMaskCommand);
      }
      return;
    }

    CGEventFlags modFlags = 0;
    if (ev.ctrl) modFlags |= kCGEventFlagMaskControl;
    if (ev.shift) modFlags |= kCGEventFlagMaskShift;
    if (ev.alt) modFlags |= kCGEventFlagMaskAlternate;
    if (ev.meta) modFlags |= kCGEventFlagMaskCommand;

    CGRect bounds = (targetBounds && targetBounds->size.width > 0 && targetBounds->size.height > 0)
        ? *targetBounds
        : CGDisplayBounds(CGMainDisplayID());
    double dispW = std::max(1.0, static_cast<double>(bounds.size.width));
    double dispH = std::max(1.0, static_cast<double>(bounds.size.height));
    double px = bounds.origin.x + (static_cast<double>(ev.x) * dispW) / static_cast<double>(std::max(1, fbW));
    double py = bounds.origin.y + (static_cast<double>(ev.y) * dispH) / static_cast<double>(std::max(1, fbH));
    px = std::max(static_cast<double>(bounds.origin.x), std::min(static_cast<double>(bounds.origin.x) + dispW - 1.0, px));
    py = std::max(static_cast<double>(bounds.origin.y), std::min(static_cast<double>(bounds.origin.y) + dispH - 1.0, py));
    CGPoint pt = CGPointMake(px, py);

    if (ev.kind == "mouse_move") {
      uint32_t m = macMouseButtons_.load(std::memory_order_relaxed);
      CGEventType mt = kCGEventMouseMoved;
      CGMouseButton mb = kCGMouseButtonLeft;
      if (m & 1u) { mt = kCGEventLeftMouseDragged; mb = kCGMouseButtonLeft; }
      else if (m & 2u) { mt = kCGEventRightMouseDragged; mb = kCGMouseButtonRight; }
      else if (m & 4u) { mt = kCGEventOtherMouseDragged; mb = kCGMouseButtonCenter; }
      if (CGEventRef cev = CGEventCreateMouseEvent(nullptr, mt, pt, mb)) {
        if (modFlags != 0) CGEventSetFlags(cev, modFlags);
        CGEventPost(kCGHIDEventTap, cev);
        CFRelease(cev);
      }
    } else if (ev.kind == "mouse_down" || ev.kind == "mouse_up") {
      bool down = (ev.kind == "mouse_down");
      CGMouseButton btn = kCGMouseButtonLeft;
      CGEventType et = down ? kCGEventLeftMouseDown : kCGEventLeftMouseUp;
      uint32_t btnBit = 1u;
      if (ev.button == "right") {
        btn = kCGMouseButtonRight;
        et = down ? kCGEventRightMouseDown : kCGEventRightMouseUp;
        btnBit = 2u;
      } else if (ev.button == "middle") {
        btn = kCGMouseButtonCenter;
        et = down ? kCGEventOtherMouseDown : kCGEventOtherMouseUp;
        btnBit = 4u;
      }
      if (down) macMouseButtons_.fetch_or(btnBit, std::memory_order_relaxed);
      else macMouseButtons_.fetch_and(~btnBit, std::memory_order_relaxed);
      if (CGEventRef cev = CGEventCreateMouseEvent(nullptr, et, pt, btn)) {
        if (modFlags != 0) CGEventSetFlags(cev, modFlags);
        CGEventPost(kCGHIDEventTap, cev);
        CFRelease(cev);
      }
    } else if (ev.kind == "mouse_wheel") {
      int32_t delta = (ev.deltaY < 0) ? 4 : -4;
      if (CGEventRef cev = CGEventCreateScrollWheelEvent(nullptr, kCGScrollEventUnitLine, 1, delta)) {
        if (modFlags != 0) CGEventSetFlags(cev, modFlags);
        CGEventPost(kCGHIDEventTap, cev);
        CFRelease(cev);
      }
    } else if (ev.kind == "key_tap" || ev.kind == "key_down" || ev.kind == "key_up") {
      auto postMacKey = [&](bool down) {
        CGKeyCode kc = 0;
        if (mapDomKeyToMacKeyCode(ev.key, kc)) {
          if (CGEventRef kev = CGEventCreateKeyboardEvent(nullptr, kc, down)) {
            if (modFlags != 0) CGEventSetFlags(kev, modFlags);
            CGEventPost(kCGHIDEventTap, kev);
            CFRelease(kev);
          }
        } else if (!ev.key.empty()) {
          CFStringRef cfStr = CFStringCreateWithBytes(
              kCFAllocatorDefault,
              reinterpret_cast<const UInt8*>(ev.key.data()),
              static_cast<CFIndex>(ev.key.size()),
              kCFStringEncodingUTF8,
              false);
          if (cfStr) {
            CFIndex len = std::min<CFIndex>(16, CFStringGetLength(cfStr));
            if (len > 0) {
              UniChar ubuf[16]{};
              CFStringGetCharacters(cfStr, CFRangeMake(0, len), ubuf);
              if (CGEventRef kev = CGEventCreateKeyboardEvent(nullptr, 0, down)) {
                if (modFlags != 0) CGEventSetFlags(kev, modFlags);
                CGEventKeyboardSetUnicodeString(kev, static_cast<UniCharCount>(len), ubuf);
                CGEventPost(kCGHIDEventTap, kev);
                CFRelease(kev);
              }
            }
            CFRelease(cfStr);
          }
        }
      };
      if (ev.kind == "key_tap") {
        postMacKey(true);
        postMacKey(false);
      } else {
        postMacKey(ev.kind == "key_down");
      }
    }
  }

  static void renderMacGhostConsole(const std::vector<std::string>& lines, int w, int h, std::vector<uint8_t>& rgbBuf) {
    // Minimal 5x7 ASCII glyph rows (packed 5 bits per row across 7 rows for ASCII 32..126 fallback)
    static const uint8_t kHexDigits[16][7] = {
      {14,17,19,21,25,17,14},{4,12,4,4,4,4,14},{14,17,1,6,8,16,31},{30,1,1,14,1,1,30},
      {2,6,10,18,31,2,2},{31,16,30,1,1,17,14},{14,16,30,17,17,17,14},{31,1,2,4,8,8,8},
      {14,17,17,14,17,17,14},{14,17,17,15,1,1,14},{4,10,17,31,17,17,17},{30,17,17,30,17,17,30},
      {14,17,16,16,16,17,14},{28,18,17,17,17,18,28},{31,16,16,28,16,16,31},{31,16,16,28,16,16,16}
    };
    auto getGlyphRow = [](unsigned char ch, int r) -> uint8_t {
      if (ch == ' ') return 0;
      if (ch >= '0' && ch <= '9') return kHexDigits[ch - '0'][r];
      if (ch >= 'a' && ch <= 'z') ch = static_cast<unsigned char>(ch - 32);
      switch (ch) {
        case 'A': return kHexDigits[10][r]; case 'B': return kHexDigits[11][r];
        case 'C': return kHexDigits[12][r]; case 'D': return kHexDigits[13][r];
        case 'E': return kHexDigits[14][r]; case 'F': return kHexDigits[15][r];
        case 'G': { static const uint8_t g[7] = {14,16,16,23,17,17,15}; return g[r]; }
        case 'H': { static const uint8_t g[7] = {17,17,17,31,17,17,17}; return g[r]; }
        case 'I': { static const uint8_t g[7] = {14,4,4,4,4,4,14}; return g[r]; }
        case 'J': { static const uint8_t g[7] = {7,2,2,2,18,18,12}; return g[r]; }
        case 'K': { static const uint8_t g[7] = {17,18,20,24,20,18,17}; return g[r]; }
        case 'L': { static const uint8_t g[7] = {16,16,16,16,16,16,31}; return g[r]; }
        case 'M': { static const uint8_t g[7] = {17,27,21,21,17,17,17}; return g[r]; }
        case 'N': { static const uint8_t g[7] = {17,25,21,19,17,17,17}; return g[r]; }
        case 'O': { static const uint8_t g[7] = {14,17,17,17,17,17,14}; return g[r]; }
        case 'P': { static const uint8_t g[7] = {30,17,17,30,16,16,16}; return g[r]; }
        case 'Q': { static const uint8_t g[7] = {14,17,17,17,21,18,13}; return g[r]; }
        case 'R': { static const uint8_t g[7] = {30,17,17,30,20,18,17}; return g[r]; }
        case 'S': { static const uint8_t g[7] = {15,16,16,14,1,1,30}; return g[r]; }
        case 'T': { static const uint8_t g[7] = {31,4,4,4,4,4,4}; return g[r]; }
        case 'U': { static const uint8_t g[7] = {17,17,17,17,17,17,14}; return g[r]; }
        case 'V': { static const uint8_t g[7] = {17,17,17,17,17,10,4}; return g[r]; }
        case 'W': { static const uint8_t g[7] = {17,17,17,21,21,27,17}; return g[r]; }
        case 'X': { static const uint8_t g[7] = {17,17,10,4,10,17,17}; return g[r]; }
        case 'Y': { static const uint8_t g[7] = {17,17,10,4,4,4,4}; return g[r]; }
        case 'Z': { static const uint8_t g[7] = {31,1,2,4,8,16,31}; return g[r]; }
        case '.': return r == 6 ? 4 : 0;
        case ',': return r == 5 ? 4 : (r == 6 ? 8 : 0);
        case ':': return (r == 2 || r == 5) ? 4 : 0;
        case ';': return r == 2 ? 4 : (r == 5 ? 4 : (r == 6 ? 8 : 0));
        case '-': return r == 3 ? 31 : 0;
        case '_': return r == 6 ? 31 : 0;
        case '+': return r == 3 ? 14 : (r == 2 || r == 4 ? 4 : 0);
        case '=': return (r == 2 || r == 4) ? 31 : 0;
        case '/': return (r < 7) ? static_cast<uint8_t>(1 << (r / 2 + 1)) : 0;
        case '>': return r == 3 ? 4 : ((r == 2 || r == 4) ? 8 : ((r == 1 || r == 5) ? 16 : 0));
        case '$': return (r == 0 || r == 3 || r == 6) ? 14 : 4;
        case '[': return (r == 0 || r == 6) ? 12 : 8;
        case ']': return (r == 0 || r == 6) ? 12 : 4;
        case '(': return (r == 0 || r == 6) ? 6 : 8;
        case ')': return (r == 0 || r == 6) ? 12 : 2;
        default: return (r == 0 || r == 6) ? 14 : 10;
      }
    };

    rgbBuf.assign(static_cast<size_t>(w) * static_cast<size_t>(h) * 4u, 0);
    // Fill dark slate terminal background + top header strip
    for (int y = 0; y < h; ++y) {
      bool hdr = (y < 28);
      for (int x = 0; x < w; ++x) {
        size_t o = (static_cast<size_t>(y) * w + x) * 4u;
        rgbBuf[o + 0] = hdr ? 38 : 20;  // B
        rgbBuf[o + 1] = hdr ? 23 : 12;  // G
        rgbBuf[o + 2] = hdr ? 15 : 8;   // R
        rgbBuf[o + 3] = 255;
      }
    }

    auto drawLine = [&](const std::string& s, int startX, int startY, int scale, uint8_t r, uint8_t g, uint8_t b) {
      int cx = startX;
      for (unsigned char ch : s) {
        if (cx + 6 * scale >= w - 8) break;
        for (int row = 0; row < 7; ++row) {
          uint8_t bits = getGlyphRow(ch, row);
          for (int col = 0; col < 5; ++col) {
            if ((bits >> (4 - col)) & 1) {
              for (int sy = 0; sy < scale; ++sy) {
                for (int sx = 0; sx < scale; ++sx) {
                  int px = cx + col * scale + sx;
                  int py = startY + row * scale + sy;
                  if (px >= 0 && px < w && py >= 0 && py < h) {
                    size_t o = (static_cast<size_t>(py) * w + px) * 4u;
                    rgbBuf[o + 0] = b;
                    rgbBuf[o + 1] = g;
                    rgbBuf[o + 2] = r;
                    rgbBuf[o + 3] = 255;
                  }
                }
              }
            }
          }
        }
        cx += 6 * scale;
      }
    };

    drawLine("VITRINE MACOS GHOST BACKSTAGE SESSION (USER UNDISTURBED)", 12, 8, 2, 56, 189, 248);
    int maxVisible = (h - 44) / 18;
    int startIdx = lines.size() > static_cast<size_t>(maxVisible) ? static_cast<int>(lines.size() - maxVisible) : 0;
    int cy = 38;
    for (int i = startIdx; i < static_cast<int>(lines.size()); ++i) {
      drawLine(lines[static_cast<size_t>(i)], 12, cy, 2, 226, 232, 240);
      cy += 18;
    }
  }
#endif

#ifndef __APPLE__
  static std::string detectActiveConsoleSessionType(
      uid_t* outUid = nullptr,
      std::string* outUser = nullptr) {
    std::string lctl = findBinaryInPath({"loginctl"});
    if (lctl.empty()) return "";
    int pfd[2]{-1, -1};
    if (::pipe(pfd) != 0) return "";
    setFdCloexec(pfd[0]);
    setFdCloexec(pfd[1]);
    pid_t pid = ::fork();
    if (pid == 0) {
      ::dup2(pfd[1], STDOUT_FILENO);
      int dn = ::open("/dev/null", O_RDWR);
      if (dn >= 0) { ::dup2(dn, STDIN_FILENO); ::dup2(dn, STDERR_FILENO); }
      closeAllFdsFrom(STDERR_FILENO + 1);
      const char* shCmd =
          "for sid in $(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}'); do "
          "  props=$(loginctl show-session \"$sid\" -p Name -p Class -p State -p Active -p Type -p User 2>/dev/null); "
          "  u=''; cls=''; st=''; act=''; typ=''; uid=''; "
          "  while IFS='=' read -r k v; do case \"$k\" in "
          "    Name) u=$v;; Class) cls=$v;; State) st=$v;; Active) act=$v;; Type) typ=$v;; User) uid=$v;; "
          "  esac; done <<EOF\n$props\nEOF\n"
          "  if [ \"$cls\" = \"user\" ] && { [ \"$st\" = \"active\" ] || [ \"$act\" = \"yes\" ]; } && "
          "     { [ \"$typ\" = \"wayland\" ] || [ \"$typ\" = \"x11\" ]; } && [ -n \"$u\" ] && [ \"$u\" != \"root\" ]; then "
          "    printf '%s\\t%s\\t%s\\n' \"$typ\" \"$u\" \"$uid\"; exit 0; fi; "
          "done";
      const char* argv[] = {"/bin/sh", "-c", shCmd, nullptr};
      ::execv("/bin/sh", const_cast<char* const*>(argv));
      ::_exit(127);
    }
    ::close(pfd[1]);
    std::string res;
    if (pid > 0) {
      char buf[512];
      int64_t deadline = getMonotonicMs() + 2500;
      while (res.size() < 4096) {
        int64_t rem = deadline - getMonotonicMs();
        if (rem <= 0) break;
        struct pollfd pf{pfd[0], POLLIN, 0};
        if (::poll(&pf, 1, static_cast<int>(rem)) <= 0) break;
        ssize_t n = ::read(pfd[0], buf, sizeof(buf));
        if (n <= 0) break;
        res.append(buf, static_cast<size_t>(n));
      }
      ::close(pfd[0]);
      waitOrKillChild(pid, 500, false);
    } else {
      ::close(pfd[0]);
      return "";
    }
    std::string line = trimStr(res);
    if (line.empty()) return "";
    size_t t1 = line.find('\t');
    std::string sType = trimStr(t1 == std::string::npos ? line : line.substr(0, t1));
    if (t1 != std::string::npos) {
      size_t t2 = line.find('\t', t1 + 1);
      std::string uName = trimStr(t2 == std::string::npos ? line.substr(t1 + 1) : line.substr(t1 + 1, t2 - t1 - 1));
      std::string uIdStr = (t2 == std::string::npos) ? "" : trimStr(line.substr(t2 + 1));
      if (outUser) *outUser = uName;
      if (outUid && !uIdStr.empty()) {
        *outUid = static_cast<uid_t>(std::strtoul(uIdStr.c_str(), nullptr, 10));
      }
    }
    return sType;
  }

  static bool detectActiveWaylandConsoleSession(
      uid_t& outUid,
      gid_t& outGid,
      std::string& outUser,
      std::string& outHome,
      std::string& outRuntimeDir,
      std::string& outWaylandDisp,
      std::string& outDbusAddr) {
    uid_t sessUid = 0;
    std::string sessUser;
    std::string sessType = detectActiveConsoleSessionType(&sessUid, &sessUser);
    if (!sessType.empty()) {
      if (sessType != "wayland") return false;
      struct passwd* pw = !sessUser.empty() ? ::getpwnam(sessUser.c_str())
                                            : (sessUid > 0 ? ::getpwuid(sessUid) : nullptr);
      if (pw && pw->pw_uid != 0) {
        std::string rtDir = "/run/user/" + std::to_string(static_cast<unsigned long>(pw->pw_uid));
        std::string busSock = rtDir + "/bus";
        std::string wDisp;
        if (DIR* sd = ::opendir(rtDir.c_str())) {
          struct dirent* se;
          while ((se = ::readdir(sd)) != nullptr) {
            if (std::strncmp(se->d_name, "wayland-", 8) == 0 && std::strstr(se->d_name, ".lock") == nullptr) {
              wDisp = se->d_name;
              break;
            }
          }
          ::closedir(sd);
        }
        if (!wDisp.empty() && fileExists(busSock)) {
          outUid = pw->pw_uid;
          outGid = pw->pw_gid;
          outUser = pw->pw_name ? pw->pw_name : "";
          outHome = pw->pw_dir ? pw->pw_dir : "/tmp";
          outRuntimeDir = rtDir;
          outWaylandDisp = wDisp;
          outDbusAddr = "unix:path=" + busSock;
          return true;
        }
      }
      return false;
    }

    const char* xdgType = ::getenv("XDG_SESSION_TYPE");
    if (xdgType && std::strcmp(xdgType, "x11") == 0) return false;

    DIR* ru = ::opendir("/run/user");
    if (!ru) return false;
    struct dirent* ue;
    bool found = false;
    while ((ue = ::readdir(ru)) != nullptr) {
      if (ue->d_name[0] < '0' || ue->d_name[0] > '9') continue;
      uid_t uid = static_cast<uid_t>(std::strtoul(ue->d_name, nullptr, 10));
      if (uid == 0) continue;
      std::string rtDir = std::string("/run/user/") + ue->d_name;
      std::string busSock = rtDir + "/bus";
      if (!fileExists(busSock)) continue;

      std::string wDisp;
      if (DIR* sd = ::opendir(rtDir.c_str())) {
        struct dirent* se;
        while ((se = ::readdir(sd)) != nullptr) {
          if (std::strncmp(se->d_name, "wayland-", 8) == 0 && std::strstr(se->d_name, ".lock") == nullptr) {
            wDisp = se->d_name;
            break;
          }
        }
        ::closedir(sd);
      }
      if (wDisp.empty()) continue;

      struct passwd* pw = ::getpwuid(uid);
      if (!pw) continue;
      outUid = uid;
      outGid = pw->pw_gid;
      outUser = pw->pw_name ? pw->pw_name : "";
      outHome = pw->pw_dir ? pw->pw_dir : "/tmp";
      outRuntimeDir = rtDir;
      outWaylandDisp = wDisp;
      outDbusAddr = "unix:path=" + busSock;
      found = true;
      break;
    }
    ::closedir(ru);
    return found;
  }

  static const char* waylandPortalHelperScript() {
    return R"VPY(
import sys, os, time, json, struct, threading, pathlib, subprocess
import gi
gi.require_version('Gio', '2.0')
gi.require_version('GLib', '2.0')
gi.require_version('Gst', '1.0')
from gi.repository import Gio, GLib, Gst

INIT_FPS = max(2, min(30, int(sys.argv[1]) if len(sys.argv) > 1 else 12))
MAX_W = max(640, min(3840, int(sys.argv[2]) if len(sys.argv) > 2 else 1920))
INIT_QUAL = max(30, min(95, int(sys.argv[3]) if len(sys.argv) > 3 else 75))
INIT_MON = int(sys.argv[4]) if len(sys.argv) > 4 else -1
INIT_CODEC = (sys.argv[5] if len(sys.argv) > 5 else 'jpeg').strip().lower()
INIT_CURSOR = (sys.argv[6] if len(sys.argv) > 6 else '1').strip() != '0'
T0_MONO = time.monotonic()

w_lock = threading.Lock()
def write_pkt(magic4, w, h, payload):
    hdr = struct.pack('>4sHHI', magic4, w & 0xffff, h & 0xffff, len(payload))
    buf = hdr + payload
    with w_lock:
        off = 0
        while off < len(buf):
            n = os.write(1, buf[off:])
            if n <= 0:
                raise BrokenPipeError()
            off += n

def send_stat(state, detail):
    try:
        write_pkt(b'STAT', 0, 0, (state + '|' + detail).encode('utf-8', 'replace'))
    except Exception:
        pass

Gst.init(None)
if not Gst.ElementFactory.find('pipewiresrc') or not Gst.ElementFactory.find('jpegenc'):
    send_stat('unavailable', 'Wayland capture requires gstreamer1.0-pipewire and gstreamer1.0-plugins-good.')
    sys.exit(0)

bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
sender_clean = bus.get_unique_name().lstrip(':').replace('.', '_')
tok_seq = [0]
def next_tok(pfx):
    tok_seq[0] += 1
    return f'{pfx}_{os.getpid()}_{tok_seq[0]}'

def portal_call(iface, method, args_tuple, handle_tok, timeout_sec=35.0):
    box = []
    actual_handle = [f'/org/freedesktop/portal/desktop/request/{sender_clean}/{handle_tok}']
    def on_resp(conn, sender, path, i_name, sig, params):
        if path == actual_handle[0] or path.endswith('/' + handle_tok):
            rc, res = params.unpack()
            box.append((rc, res))
    sub = bus.signal_subscribe(
        'org.freedesktop.portal.Desktop',
        'org.freedesktop.portal.Request',
        'Response', None, None, Gio.DBusSignalFlags.NONE, on_resp
    )
    try:
        ret = bus.call_sync(
            'org.freedesktop.portal.Desktop',
            '/org/freedesktop/portal/desktop',
            iface, method, args_tuple,
            GLib.VariantType('(o)'),
            Gio.DBusCallFlags.NONE, 15000, None
        )
        actual_handle[0] = ret.unpack()[0]
        ctx = GLib.MainContext.default()
        deadline = time.monotonic() + timeout_sec
        while not box and time.monotonic() < deadline:
            ctx.iteration(False)
            if not box:
                time.sleep(0.015)
        if not box:
            return (-1, {})
        return box[0]
    finally:
        bus.signal_unsubscribe(sub)

cache_dir = pathlib.Path.home() / '.cache'
cache_dir.mkdir(parents=True, exist_ok=True)
tok_file = cache_dir / 'vitrine-wayland-restore.token'

def close_portal_sess(sp):
    if not sp:
        return
    try:
        bus.call_sync('org.freedesktop.portal.Desktop', sp, 'org.freedesktop.portal.Session', 'Close', None, None, Gio.DBusCallFlags.NONE, 2000, None)
    except Exception:
        pass

def start_portal_session(use_saved_tok, allow_multiple=True):
    ht1 = next_tok('vit_cs')
    st1 = next_tok('vit_sess')
    rc, res = portal_call(
        'org.freedesktop.portal.RemoteDesktop', 'CreateSession',
        GLib.Variant('(a{sv})', ({
            'handle_token': GLib.Variant('s', ht1),
            'session_handle_token': GLib.Variant('s', st1)
        },)),
        ht1, 15.0
    )
    if rc != 0 or 'session_handle' not in res:
        return (None, None, None)
    sp = res['session_handle']

    saved_tok = ''
    if use_saved_tok and tok_file.exists():
        try:
            saved_tok = tok_file.read_text(encoding='utf-8').strip()
        except Exception:
            saved_tok = ''

    ht2 = next_tok('vit_dev')
    dev_opts = {
        'handle_token': GLib.Variant('s', ht2),
        'types': GLib.Variant('u', 3),
        'persist_mode': GLib.Variant('u', 2)
    }
    if saved_tok:
        dev_opts['restore_token'] = GLib.Variant('s', saved_tok)
    try:
        rc2, _ = portal_call('org.freedesktop.portal.RemoteDesktop', 'SelectDevices', GLib.Variant('(oa{sv})', (sp, dev_opts)), ht2, 15.0)
    except Exception:
        ht2 = next_tok('vit_dev2')
        rc2, _ = portal_call('org.freedesktop.portal.RemoteDesktop', 'SelectDevices', GLib.Variant('(oa{sv})', (sp, {'handle_token': GLib.Variant('s', ht2), 'types': GLib.Variant('u', 3)})), ht2, 15.0)
    if rc2 != 0:
        close_portal_sess(sp)
        return (None, None, None)

    ht3 = next_tok('vit_src')
    src_opts = {
        'handle_token': GLib.Variant('s', ht3),
        'types': GLib.Variant('u', 1),
        'multiple': GLib.Variant('b', bool(allow_multiple)),
        'cursor_mode': GLib.Variant('u', 2 if INIT_CURSOR else 1)
    }
    rc3, _ = portal_call('org.freedesktop.portal.ScreenCast', 'SelectSources', GLib.Variant('(oa{sv})', (sp, src_opts)), ht3, 15.0)
    if rc3 != 0 and allow_multiple:
        close_portal_sess(sp)
        return ('retry_single', None, None)
    if rc3 != 0:
        close_portal_sess(sp)
        return (None, None, None)

    send_stat('starting', 'Awaiting Wayland desktop sharing approval...')
    ht4 = next_tok('vit_st')
    rc4, res4 = portal_call('org.freedesktop.portal.RemoteDesktop', 'Start', GLib.Variant('(osa{sv})', (sp, '', {'handle_token': GLib.Variant('s', ht4)})), ht4, 60.0)
    if rc4 != 0:
        close_portal_sess(sp)
        return ('retry_no_tok' if saved_tok else None, None, None)
    return (sp, res4, True)

sess_path, start_res, ok_flag = start_portal_session(True, True)
if sess_path == 'retry_single':
    sess_path, start_res, ok_flag = start_portal_session(True, False)
if sess_path == 'retry_no_tok':
    try:
        tok_file.unlink(missing_ok=True)
    except Exception:
        pass
    sess_path, start_res, ok_flag = start_portal_session(False, True)
    if sess_path == 'retry_single':
        sess_path, start_res, ok_flag = start_portal_session(False, False)

if not sess_path or not ok_flag or not isinstance(start_res, dict) or not start_res.get('streams'):
    send_stat('unavailable', 'Wayland screen sharing permission declined or unavailable.')
    sys.exit(0)

new_tok = start_res.get('restore_token')
if isinstance(new_tok, str) and new_tok:
    try:
        try:
            os.chmod(str(cache_dir), 0o700)
        except Exception:
            pass
        tmp_tok = str(tok_file) + f'.tmp.{os.getpid()}'
        tfd = os.open(tmp_tok, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(tfd, new_tok.encode('utf-8'))
        finally:
            os.close(tfd)
        os.replace(tmp_tok, str(tok_file))
    except Exception:
        pass

displays_meta = []
for idx, sentry in enumerate(start_res.get('streams') or []):
    nid = int(sentry[0])
    sp_d = sentry[1] if len(sentry) > 1 and isinstance(sentry[1], dict) else {}
    rsz = sp_d.get('size')
    rpos = sp_d.get('position')
    w_s = int(rsz[0]) if isinstance(rsz, (tuple, list)) and len(rsz) >= 2 else 1920
    h_s = int(rsz[1]) if isinstance(rsz, (tuple, list)) and len(rsz) >= 2 else 1080
    lx = int(rpos[0]) if isinstance(rpos, (tuple, list)) and len(rpos) >= 2 else 0
    ty = int(rpos[1]) if isinstance(rpos, (tuple, list)) and len(rpos) >= 2 else 0
    displays_meta.append({
        'index': idx,
        'name': str(sp_d.get('id') or f'Display {idx + 1}'),
        'width': w_s,
        'height': h_s,
        'left': lx,
        'top': ty,
        'primary': (idx == 0),
        '_has_sz': bool(isinstance(rsz, (tuple, list)) and len(rsz) >= 2),
        '_node_id': nid,
    })

active_idx = INIT_MON if 0 <= INIT_MON < len(displays_meta) else 0
cur_mon = displays_meta[active_idx]
node_id = cur_mon['_node_id']

def emit_displays_pkt():
    clean = [{
        'index': d['index'], 'name': d['name'], 'width': d['width'],
        'height': d['height'], 'left': d['left'], 'top': d['top'], 'primary': d['primary']
    } for d in displays_meta]
    try:
        write_pkt(b'DISP', active_idx, 0, json.dumps(clean).encode('utf-8'))
    except Exception:
        pass

def calc_out_dim(sw, sh, max_w):
    if sw <= 0 or sh <= 0:
        return (1280, 720)
    if sw > max_w:
        ow = max_w & ~7
        oh = max(8, ((sh * ow) // sw) & ~7)
        return (ow, oh)
    return ((sw + 1) & ~1, (sh + 1) & ~1)

fd_res, fd_list = bus.call_with_unix_fd_list_sync(
    'org.freedesktop.portal.Desktop',
    '/org/freedesktop/portal/desktop',
    'org.freedesktop.portal.ScreenCast',
    'OpenPipeWireRemote',
    GLib.Variant('(oa{sv})', (sess_path, {})),
    GLib.VariantType('(h)'),
    Gio.DBusCallFlags.NONE, 10000, None, None
)
pw_fd = fd_list.steal_fds()[fd_res.unpack()[0]]

def pick_gst_encoder(codec):
    if codec == 'h264' and Gst.ElementFactory.find('h264parse'):
        for elem, hw, p_tpl in [
            ('nvh264enc', True, 'pipewiresrc name=pwsrc fd={fd} path={nid} do-timestamp=true keepalive-time=500 ! videoconvert ! videoscale ! capsfilter name=sc ! videorate max-rate={fps} ! video/x-raw,format=NV12 ! nvh264enc preset=low-latency-hq zerolatency=true gop-size=180 ! h264parse config-interval=-1 ! video/x-h264,stream-format=byte-stream,alignment=au ! appsink name=sink emit-signals=true max-buffers=1 drop=true sync=false'),
            ('vah264enc', True, 'pipewiresrc name=pwsrc fd={fd} path={nid} do-timestamp=true keepalive-time=500 ! videoconvert ! videoscale ! capsfilter name=sc ! videorate max-rate={fps} ! video/x-raw,format=NV12 ! vah264enc key-int-max=180 ! h264parse config-interval=-1 ! video/x-h264,stream-format=byte-stream,alignment=au ! appsink name=sink emit-signals=true max-buffers=1 drop=true sync=false'),
            ('vaapih264enc', True, 'pipewiresrc name=pwsrc fd={fd} path={nid} do-timestamp=true keepalive-time=500 ! videoconvert ! videoscale ! capsfilter name=sc ! videorate max-rate={fps} ! video/x-raw,format=NV12 ! vaapih264enc keyframe-period=180 ! h264parse config-interval=-1 ! video/x-h264,stream-format=byte-stream,alignment=au ! appsink name=sink emit-signals=true max-buffers=1 drop=true sync=false'),
            ('x264enc', False, 'pipewiresrc name=pwsrc fd={fd} path={nid} do-timestamp=true keepalive-time=500 ! videoconvert ! videoscale ! capsfilter name=sc ! videorate max-rate={fps} ! video/x-raw,format=I420 ! x264enc name=henc tune=zerolatency speed-preset=ultrafast key-int-max=180 bframes=0 ! h264parse config-interval=-1 ! video/x-h264,stream-format=byte-stream,alignment=au ! appsink name=sink emit-signals=true max-buffers=1 drop=true sync=false'),
            ('openh264enc', False, 'pipewiresrc name=pwsrc fd={fd} path={nid} do-timestamp=true keepalive-time=500 ! videoconvert ! videoscale ! capsfilter name=sc ! videorate max-rate={fps} ! video/x-raw,format=I420 ! openh264enc name=henc complexity=low gop-size=180 ! h264parse config-interval=-1 ! video/x-h264,stream-format=byte-stream,alignment=au ! appsink name=sink emit-signals=true max-buffers=1 drop=true sync=false'),
        ]:
            if Gst.ElementFactory.find(elem):
                return (1, hw, p_tpl)
    if codec == 'vp9':
        for elem, hw, p_tpl in [
            ('vavp9enc', True, 'pipewiresrc name=pwsrc fd={fd} path={nid} do-timestamp=true keepalive-time=500 ! videoconvert ! videoscale ! capsfilter name=sc ! videorate max-rate={fps} ! video/x-raw,format=NV12 ! vavp9enc key-int-max=180 ! appsink name=sink emit-signals=true max-buffers=1 drop=true sync=false'),
            ('vaapivp9enc', True, 'pipewiresrc name=pwsrc fd={fd} path={nid} do-timestamp=true keepalive-time=500 ! videoconvert ! videoscale ! capsfilter name=sc ! videorate max-rate={fps} ! video/x-raw,format=NV12 ! vaapivp9enc keyframe-period=180 ! appsink name=sink emit-signals=true max-buffers=1 drop=true sync=false'),
            ('vp9enc', False, 'pipewiresrc name=pwsrc fd={fd} path={nid} do-timestamp=true keepalive-time=500 ! videoconvert ! videoscale ! capsfilter name=sc ! videorate max-rate={fps} ! video/x-raw,format=I420 ! vp9enc deadline=1 cpu-used=8 keyframe-max-dist=180 ! appsink name=sink emit-signals=true max-buffers=1 drop=true sync=false'),
        ]:
            if Gst.ElementFactory.find(elem):
                return (2, hw, p_tpl)
    if codec == 'av1':
        for elem, hw, p_tpl in [
            ('nvav1enc', True, 'pipewiresrc name=pwsrc fd={fd} path={nid} do-timestamp=true keepalive-time=500 ! videoconvert ! videoscale ! capsfilter name=sc ! videorate max-rate={fps} ! video/x-raw,format=NV12 ! nvav1enc gop-size=180 ! appsink name=sink emit-signals=true max-buffers=1 drop=true sync=false'),
            ('vaav1enc', True, 'pipewiresrc name=pwsrc fd={fd} path={nid} do-timestamp=true keepalive-time=500 ! videoconvert ! videoscale ! capsfilter name=sc ! videorate max-rate={fps} ! video/x-raw,format=NV12 ! vaav1enc key-int-max=180 ! appsink name=sink emit-signals=true max-buffers=1 drop=true sync=false'),
            ('svtav1enc', False, 'pipewiresrc name=pwsrc fd={fd} path={nid} do-timestamp=true keepalive-time=500 ! videoconvert ! videoscale ! capsfilter name=sc ! videorate max-rate={fps} ! video/x-raw,format=I420 ! svtav1enc preset=10 ! appsink name=sink emit-signals=true max-buffers=1 drop=true sync=false'),
        ]:
            if Gst.ElementFactory.find(elem):
                return (3, hw, p_tpl)
    return None

src_dim = [cur_mon['width'], cur_mon['height']]
out_dim = [src_dim[0], src_dim[1]]

state_cfg = {
    'fps': INIT_FPS, 'max_w': MAX_W, 'qual': INIT_QUAL,
    'last_frame': 0.0, 'scaled_caps_set': False,
    'active_idx': active_idx, 'node_id': node_id,
    'codec': INIT_CODEC if (INIT_CODEC in ('h264', 'vp9', 'av1') and pick_gst_encoder(INIT_CODEC)) else 'jpeg',
    'codec_id': 0, 'codec_hw': False
}
main_loop = GLib.MainLoop()
pl_refs = {'pipeline': None, 'pw_src': None, 'sc_filt': None, 'jenc': None, 'sink': None}

def apply_scale_caps(sw, sh, max_w):
    sc_filt = pl_refs.get('sc_filt')
    if not sc_filt:
        return
    ow, oh = calc_out_dim(sw, sh, max_w)
    out_dim[0], out_dim[1] = ow, oh
    if ow != sw or oh != sh:
        sc_filt.set_property('caps', Gst.Caps.from_string(f'video/x-raw,width={ow},height={oh}'))
    else:
        sc_filt.set_property('caps', Gst.Caps.new_any())

def on_sample(app_sink):
    sample = app_sink.emit('pull-sample')
    if not sample:
        return Gst.FlowReturn.OK
    now = time.monotonic()
    min_dt = 1.0 / max(2, state_cfg['fps'])
    if state_cfg['codec'] == 'jpeg' and state_cfg['last_frame'] > 0 and (now - state_cfg['last_frame']) < min_dt * 0.85:
        return Gst.FlowReturn.OK
    caps = sample.get_caps()
    w, h = out_dim[0], out_dim[1]
    if caps and caps.get_size() > 0:
        st = caps.get_structure(0)
        ok_w, cw = st.get_int('width')
        ok_h, ch = st.get_int('height')
        if ok_w and ok_h and cw > 0 and ch > 0:
            w, h = cw, ch
            out_dim[0], out_dim[1] = cw, ch
            cm = displays_meta[state_cfg['active_idx']]
            if not cm['_has_sz'] and not state_cfg['scaled_caps_set']:
                src_dim[0], src_dim[1] = cw, ch
                cm['width'], cm['height'] = cw, ch
                cm['_has_sz'] = True
                state_cfg['scaled_caps_set'] = True
                emit_displays_pkt()
                ow, oh = calc_out_dim(cw, ch, state_cfg['max_w'])
                if ow != cw or oh != ch:
                    out_dim[0], out_dim[1] = ow, oh
                    GLib.idle_add(lambda: pl_refs['sc_filt'].set_property('caps', Gst.Caps.from_string(f'video/x-raw,width={ow},height={oh}')) if pl_refs['sc_filt'] else False)
    buf = sample.get_buffer()
    ok_m, map_info = buf.map(Gst.MapFlags.READ)
    if ok_m:
        try:
            state_cfg['last_frame'] = now
            if state_cfg['codec'] in ('h264', 'vp9', 'av1') and state_cfg['codec_id'] in (1, 2, 3):
                is_key = not buf.has_flags(Gst.BufferFlags.DELTA_UNIT)
                fl = (1 if is_key else 0) | (2 if state_cfg['codec_hw'] else 0)
                ts_ms = int((now - T0_MONO) * 1000) & 0xFFFFFFFF
                if state_cfg['codec_id'] == 1:
                    hdr_ex = struct.pack('>BI', fl, ts_ms)
                    write_pkt(b'H264', w, h, hdr_ex + bytes(map_info.data))
                else:
                    hdr_ex = struct.pack('>BBI', state_cfg['codec_id'], fl, ts_ms)
                    write_pkt(b'VVID', w, h, hdr_ex + bytes(map_info.data))
            else:
                write_pkt(b'FRAM', w, h, bytes(map_info.data))
        except Exception:
            GLib.idle_add(main_loop.quit)
        finally:
            buf.unmap(map_info)
    return Gst.FlowReturn.OK

def on_gst_err(b, m):
    if m.type == Gst.MessageType.ERROR:
        if state_cfg['codec'] in ('h264', 'vp9', 'av1'):
            state_cfg['codec'] = 'jpeg'
            state_cfg['codec_id'] = 0
            state_cfg['codec_hw'] = False
            GLib.idle_add(rebuild_pipeline, 'jpeg')
        else:
            GLib.idle_add(main_loop.quit)

def build_and_start_pipeline(target_codec):
    cur_nid = state_cfg['node_id']
    picked = pick_gst_encoder(target_codec) if target_codec in ('h264', 'vp9', 'av1') else None
    if picked is not None:
        cid, is_hw, p_tpl = picked
        try:
            p_str = p_tpl.format(fd=pw_fd, nid=cur_nid, fps=state_cfg['fps'])
            pl = Gst.parse_launch(p_str)
            state_cfg['codec'] = target_codec
            state_cfg['codec_id'] = cid
            state_cfg['codec_hw'] = is_hw
        except Exception:
            pl = None
            target_codec = 'jpeg'
    else:
        pl = None
    if pl is None:
        state_cfg['codec'] = 'jpeg'
        state_cfg['codec_id'] = 0
        state_cfg['codec_hw'] = False
        p_str = f'pipewiresrc name=pwsrc fd={pw_fd} path={cur_nid} do-timestamp=true keepalive-time=500 ! videoconvert ! videoscale ! capsfilter name=sc ! jpegenc name=jenc quality={state_cfg["qual"]} ! appsink name=sink emit-signals=true max-buffers=1 drop=true sync=false'
        pl = Gst.parse_launch(p_str)
    pl_refs['pipeline'] = pl
    pl_refs['pw_src'] = pl.get_by_name('pwsrc')
    pl_refs['sc_filt'] = pl.get_by_name('sc')
    pl_refs['jenc'] = pl.get_by_name('jenc')
    pl_refs['sink'] = pl.get_by_name('sink')
    if cur_mon['_has_sz']:
        apply_scale_caps(src_dim[0], src_dim[1], state_cfg['max_w'])
    pl_refs['sink'].connect('new-sample', on_sample)
    bg = pl.get_bus()
    bg.add_signal_watch()
    bg.connect('message::error', on_gst_err)
    pl.set_state(Gst.State.PLAYING)

def rebuild_pipeline(target_codec):
    old = pl_refs.get('pipeline')
    if old is not None:
        try:
            old.set_state(Gst.State.NULL)
        except Exception:
            pass
    build_and_start_pipeline(target_codec)
    return False

build_and_start_pipeline(state_cfg['codec'])

KEY_MAP = {
    'Enter': 0xFF0D, 'Backspace': 0xFF08, 'Tab': 0xFF09, 'Escape': 0xFF1B,
    'Delete': 0xFFFF, 'Insert': 0xFF63, 'Home': 0xFF50, 'End': 0xFF57,
    'PageUp': 0xFF55, 'PageDown': 0xFF56, 'CapsLock': 0xFFE5, 'PrintScreen': 0xFF61,
    'ArrowUp': 0xFF52, 'ArrowDown': 0xFF54, 'ArrowLeft': 0xFF51, 'ArrowRight': 0xFF53,
    ' ': 0x0020, 'Control': 0xFFE3, 'Alt': 0xFFE9, 'Shift': 0xFFE1,
    'Meta': 0xFFEB, 'Super': 0xFFEB, 'Super_L': 0xFFEB,
    'F1': 0xFFBE, 'F2': 0xFFBF, 'F3': 0xFFC0, 'F4': 0xFFC1,
    'F5': 0xFFC2, 'F6': 0xFFC3, 'F7': 0xFFC4, 'F8': 0xFFC5,
    'F9': 0xFFC6, 'F10': 0xFFC7, 'F11': 0xFFC8, 'F12': 0xFFC9,
}

def ks_for_char(ch):
    if ch in ('\n', '\r'):
        return 0xFF0D
    if ch == '\t':
        return 0xFF09
    cp = ord(ch)
    if 0x20 <= cp <= 0x7E:
        return cp
    if cp > 0x7E:
        return 0x01000000 | cp
    return 0

def send_ks(ks, st_v):
    bus.call_sync('org.freedesktop.portal.Desktop', '/org/freedesktop/portal/desktop',
        'org.freedesktop.portal.RemoteDesktop', 'NotifyKeyboardKeysym',
        GLib.Variant('(oa{sv}iu)', (sess_path, {}, int(ks), int(st_v))), None, Gio.DBusCallFlags.NONE, 1000, None)

def dispatch_ev(ev):
    global active_idx, node_id
    kind = ev.get('event') or ev.get('type') or ''
    if kind == 'stop':
        main_loop.quit()
        return False
    if kind == 'set_quality':
        q = max(30, min(95, int(ev.get('quality', state_cfg['qual']))))
        f = max(2, min(30, int(ev.get('fps', state_cfg['fps']))))
        mw = max(640, min(3840, int(ev.get('maxWidth', state_cfg['max_w']))))
        state_cfg['fps'] = f
        state_cfg['qual'] = q
        state_cfg['max_w'] = mw
        if pl_refs.get('jenc'):
            pl_refs['jenc'].set_property('quality', q)
        apply_scale_caps(src_dim[0], src_dim[1], mw)
        return False
    if kind in ('set_cursor_options', 'set_privacy_mode'):
        return False
    if kind == 'set_codec':
        raw_want = str(ev.get('codec', 'jpeg')).lower()
        want = raw_want if raw_want in ('h264', 'vp9', 'av1', 'jpeg') else 'jpeg'
        if want != state_cfg['codec']:
            rebuild_pipeline(want)
        return False
    if kind == 'request_keyframe':
        pl = pl_refs.get('pipeline')
        if pl and state_cfg['codec'] in ('h264', 'vp9', 'av1'):
            st = Gst.Structure.new_from_string('GstForceKeyUnit,all-headers=true')
            if st:
                pl.send_event(Gst.Event.new_custom(Gst.EventType.CUSTOM_DOWNSTREAM, st))
        return False
    if kind == 'select_monitor':
        mi = int(ev.get('monitorIndex', 0))
        if mi < 0:
            mi = 0
        if 0 <= mi < len(displays_meta) and mi != state_cfg['active_idx']:
            active_idx = mi
            state_cfg['active_idx'] = mi
            nm = displays_meta[mi]
            node_id = nm['_node_id']
            state_cfg['node_id'] = node_id
            state_cfg['scaled_caps_set'] = False
            src_dim[0], src_dim[1] = nm['width'], nm['height']
            pl = pl_refs.get('pipeline')
            pw_src = pl_refs.get('pw_src')
            if pl and pw_src:
                pl.set_state(Gst.State.READY)
                pw_src.set_property('path', str(node_id))
                apply_scale_caps(src_dim[0], src_dim[1], state_cfg['max_w'])
                pl.set_state(Gst.State.PLAYING)
            emit_displays_pkt()
        return False
    try:
        if kind in ('mouse_move', 'mouse_down', 'mouse_up'):
            ow = max(1, out_dim[0])
            oh = max(1, out_dim[1])
            ax = float(max(0, min(src_dim[0] - 1, (int(ev.get('x', 0)) * src_dim[0]) / ow)))
            ay = float(max(0, min(src_dim[1] - 1, (int(ev.get('y', 0)) * src_dim[1]) / oh)))
            bus.call_sync('org.freedesktop.portal.Desktop', '/org/freedesktop/portal/desktop',
                'org.freedesktop.portal.RemoteDesktop', 'NotifyPointerMotionAbsolute',
                GLib.Variant('(oa{sv}udd)', (sess_path, {}, node_id, ax, ay)), None, Gio.DBusCallFlags.NONE, 1000, None)
            if kind in ('mouse_down', 'mouse_up'):
                bname = ev.get('button', 'left')
                btn = 273 if bname == 'right' else 274 if bname == 'middle' else 272
                bus.call_sync('org.freedesktop.portal.Desktop', '/org/freedesktop/portal/desktop',
                    'org.freedesktop.portal.RemoteDesktop', 'NotifyPointerButton',
                    GLib.Variant('(oa{sv}iu)', (sess_path, {}, btn, 1 if kind == 'mouse_down' else 0)), None, Gio.DBusCallFlags.NONE, 1000, None)
        elif kind == 'mouse_wheel':
            step = -1 if int(ev.get('deltaY', 0)) < 0 else 1
            bus.call_sync('org.freedesktop.portal.Desktop', '/org/freedesktop/portal/desktop',
                'org.freedesktop.portal.RemoteDesktop', 'NotifyPointerAxisDiscrete',
                GLib.Variant('(oa{sv}ui)', (sess_path, {}, 0, step)), None, Gio.DBusCallFlags.NONE, 1000, None)
        elif kind in ('key_down', 'key_up', 'key_tap'):
            k = ev.get('key') or ''
            ks = KEY_MAP.get(k)
            if ks is None and len(k) == 1:
                ks = ks_for_char(k)
            if ks:
                if kind == 'key_tap':
                    send_ks(ks, 1)
                    send_ks(ks, 0)
                else:
                    send_ks(ks, 1 if kind == 'key_down' else 0)
        elif kind == 'text_input':
            txt = ev.get('text') or ''
            i = 0
            while i < len(txt):
                ch = txt[i]
                if ch == '\r' and i + 1 < len(txt) and txt[i + 1] == '\n':
                    i += 1
                ks = ks_for_char(ch)
                if ks:
                    send_ks(ks, 1)
                    send_ks(ks, 0)
                i += 1
        elif kind == 'send_combo':
            c = (ev.get('text') or ev.get('combo') or '').lower()
            seq = []
            if c == 'ctrl_alt_del': seq = [0xFFE3, 0xFFE9, 0xFFFF]
            elif c == 'win': seq = [0xFFEB]
            elif c == 'alt_tab': seq = [0xFFE9, 0xFF09]
            elif c == 'alt_f4': seq = [0xFFE9, 0xFFC1]
            elif c == 'ctrl_shift_esc': seq = [0xFFE3, 0xFFE1, 0xFF1B]
            elif c in ('print_screen', 'printscreen'): seq = [0xFF61]
            elif c == 'win_l': seq = [0xFFEB, ord('l')]
            for ks in seq:
                send_ks(ks, 1)
            for ks in reversed(seq):
                send_ks(ks, 0)
        elif kind == 'clipboard':
            txt = ev.get('text') or ''
            if txt:
                try:
                    subprocess.run(['wl-copy'], input=txt.encode('utf-8'), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2, check=False)
                except Exception:
                    pass
    except Exception:
        pass
    return False

def stdin_thread():
    while True:
        line = sys.stdin.readline()
        if not line:
            GLib.idle_add(main_loop.quit)
            break
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
            GLib.idle_add(dispatch_ev, ev)
        except Exception:
            pass

emit_displays_pkt()
send_stat('active', 'Interactive Linux Wayland Desktop Capture active (Portal/PipeWire)')
threading.Thread(target=stdin_thread, daemon=True).start()
try:
    main_loop.run()
finally:
    if pl_refs.get('pipeline'):
        pl_refs['pipeline'].set_state(Gst.State.NULL)
    try:
        os.close(pw_fd)
    except Exception:
        pass
    close_portal_sess(sess_path)
)VPY";
  }

  void runWaylandPortalLoop(const std::string& sid) {
    uid_t targetUid = 0;
    gid_t targetGid = 0;
    std::string uName, uHome, uRuntime, wDisp, dbusAddr;
    if (!detectActiveWaylandConsoleSession(targetUid, targetGid, uName, uHome, uRuntime, wDisp, dbusAddr)) {
      sendStatus(sid, "unavailable", "No active Wayland user session detected; Ghost Session (Xvfb) or Background PTY works independently.");
      while (!stopReq && wsPtr && wsPtr->connected) {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
      }
      return;
    }

    std::string pyBin = findBinaryInPath({"python3"});
    if (pyBin.empty()) {
      sendStatus(sid, "unavailable", "Wayland portal capture requires python3 with GI/GStreamer; Ghost Session (Xvfb) or Background PTY works independently.");
      while (!stopReq && wsPtr && wsPtr->connected) {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
      }
      return;
    }

    int toChild[2]{-1, -1};
    int fromChild[2]{-1, -1};
    if (::pipe(toChild) != 0 || ::pipe(fromChild) != 0) {
      if (toChild[0] >= 0) { ::close(toChild[0]); ::close(toChild[1]); }
      if (fromChild[0] >= 0) { ::close(fromChild[0]); ::close(fromChild[1]); }
      sendStatus(sid, "error", "Failed to create IPC pipes for Wayland capture helper");
      return;
    }
    setFdCloexec(toChild[0]); setFdCloexec(toChild[1]);
    setFdCloexec(fromChild[0]); setFdCloexec(fromChild[1]);

    int curFps = targetFps.load();
    int curMaxW = maxWidth.load();
    int curQual = quality.load();
    int curMon = selectedMonitorIndex.load();
    int curCodecId = activeCodecId.load();
    std::string fpsStr = std::to_string(curFps);
    std::string maxWStr = std::to_string(curMaxW);
    std::string qualStr = std::to_string(curQual);
    std::string monStr = std::to_string(curMon);
    std::string codecStr = posixCodecIdToName(curCodecId);
    std::string curStr = showRemoteCursor.load() ? "1" : "0";
    std::string wScript(waylandPortalHelperScript());
    std::map<std::string, std::string> envOverrides;
    envOverrides["HOME"] = uHome;
    if (!uName.empty()) {
      envOverrides["USER"] = uName;
      envOverrides["LOGNAME"] = uName;
    }
    envOverrides["XDG_RUNTIME_DIR"] = uRuntime;
    envOverrides["DBUS_SESSION_BUS_ADDRESS"] = dbusAddr;
    envOverrides["WAYLAND_DISPLAY"] = wDisp;
    envOverrides["PYTHONUNBUFFERED"] = "1";
    std::vector<std::string> envStorage;
    std::vector<char*> envPtrs;
    buildMergedEnv(envOverrides, envStorage, envPtrs);
    const char* argv[] = {
        pyBin.c_str(), "-I", "-u", "-c", wScript.c_str(),
        fpsStr.c_str(), maxWStr.c_str(), qualStr.c_str(), monStr.c_str(), codecStr.c_str(), curStr.c_str(), nullptr};

    std::vector<gid_t> supGroups;
    if (::geteuid() == 0 && targetUid != 0 && !uName.empty()) {
      long scMaxGroups = ::sysconf(_SC_NGROUPS_MAX);
      size_t maxSupGroups = (scMaxGroups > 0) ? static_cast<size_t>(scMaxGroups) : 16;
#ifdef NGROUPS_MAX
      if (NGROUPS_MAX > 0 && static_cast<size_t>(NGROUPS_MAX) < maxSupGroups) {
        maxSupGroups = static_cast<size_t>(NGROUPS_MAX);
      }
#endif
      if (maxSupGroups == 0) maxSupGroups = 1;

      int ngroups = 64;
      std::vector<gid_t> rawGids(static_cast<size_t>(ngroups), targetGid);
      int gr = ::getgrouplist(uName.c_str(), targetGid, rawGids.data(), &ngroups);
      if (gr < 0 && ngroups > 0 && ngroups <= 1024) {
        rawGids.resize(static_cast<size_t>(ngroups));
        gr = ::getgrouplist(uName.c_str(), targetGid, rawGids.data(), &ngroups);
      }
      supGroups.push_back(targetGid);
      if (gr >= 0 && ngroups > 0) {
        int limit = std::min(ngroups, static_cast<int>(rawGids.size()));
        for (int i = 0; i < limit && supGroups.size() < maxSupGroups; ++i) {
          gid_t g = rawGids[static_cast<size_t>(i)];
          if (std::find(supGroups.begin(), supGroups.end(), g) == supGroups.end()) {
            supGroups.push_back(g);
          }
        }
      }
    }

    pid_t pid = ::fork();
    if (pid == 0) {
      ::setsid();
      ::dup2(toChild[0], STDIN_FILENO);
      ::dup2(fromChild[1], STDOUT_FILENO);
      int nullFd = ::open("/dev/null", O_RDWR);
      if (nullFd >= 0) {
        ::dup2(nullFd, STDERR_FILENO);
      }
      closeAllFdsFrom(STDERR_FILENO + 1);

      if (::geteuid() == 0 && targetUid != 0) {
        if (!uName.empty() && ::setgroups(supGroups.size(), supGroups.data()) != 0) {
          gid_t primaryOnly[1] = {targetGid};
          if (::setgroups(1, primaryOnly) != 0 && errno != EINVAL) {
            ::_exit(126);
          }
        }
        if (::setgid(targetGid) != 0) ::_exit(126);
        if (::setuid(targetUid) != 0) ::_exit(126);
      }

      ::execve(pyBin.c_str(), const_cast<char* const*>(argv), envPtrs.data());
      ::_exit(127);
    }

    ::close(toChild[0]);
    ::close(fromChild[1]);
    if (pid < 0) {
      ::close(toChild[1]);
      ::close(fromChild[0]);
      sendStatus(sid, "error", "Failed to fork Wayland portal helper");
      return;
    }

    int fl = ::fcntl(fromChild[0], F_GETFL, 0);
    if (fl >= 0) ::fcntl(fromChild[0], F_SETFL, fl | O_NONBLOCK);
    int tfl = ::fcntl(toChild[1], F_GETFL, 0);
    if (tfl >= 0) ::fcntl(toChild[1], F_SETFL, tfl | O_NONBLOCK);

    int lastSentFps = curFps;
    int lastSentMaxW = curMaxW;
    int lastSentQual = curQual;
    int lastSentMon = curMon;
    int lastSentCodecId = curCodecId;
    std::string cachedDisplaysJson;
    int cachedActiveMon = 0;
    std::vector<uint8_t> rxBuf;
    bool childEnded = false;
    uint8_t tmp[65536];

    while (!stopReq.load() && wsPtr && wsPtr->connected.load() && !childEnded) {
      int nFps = targetFps.load();
      int nMaxW = maxWidth.load();
      int nQual = quality.load();
      int nMon = selectedMonitorIndex.load();
      if (lastSentFps != nFps || lastSentMaxW != nMaxW || lastSentQual != nQual) {
        lastSentFps = nFps;
        lastSentMaxW = nMaxW;
        lastSentQual = nQual;
        std::string qLine = "{\"type\":\"set_quality\",\"fps\":" + std::to_string(lastSentFps) +
            ",\"maxWidth\":" + std::to_string(lastSentMaxW) +
            ",\"quality\":" + std::to_string(lastSentQual) + "}\n";
        if (!writeFdAll(toChild[1], qLine.data(), qLine.size())) break;
      }
      if (monitorSwitchRequested.exchange(false) || nMon != lastSentMon) {
        lastSentMon = nMon;
        std::string mLine = "{\"type\":\"select_monitor\",\"monitorIndex\":" + std::to_string(lastSentMon) + "}\n";
        if (!writeFdAll(toChild[1], mLine.data(), mLine.size())) break;
      }
      int nCodecId = activeCodecId.load();
      if (nCodecId != lastSentCodecId) {
        lastSentCodecId = nCodecId;
        std::string cLine = std::string("{\"type\":\"set_codec\",\"codec\":\"") + posixCodecIdToName(nCodecId) + "\"}\n";
        if (!writeFdAll(toChild[1], cLine.data(), cLine.size())) break;
      }
      if (forceH264Keyframe.exchange(false) && nCodecId != 0) {
        std::string kLine = "{\"type\":\"request_keyframe\"}\n";
        if (!writeFdAll(toChild[1], kLine.data(), kLine.size())) break;
      }

      std::vector<InboundEv> evs;
      {
        std::lock_guard<std::mutex> lk(queueMtx);
        evs.swap(inputEvents);
      }
      for (const auto& ev : evs) {
        std::string j = "{\"event\":\"" + jsonEscape(ev.kind) +
            "\",\"x\":" + std::to_string(ev.x) +
            ",\"y\":" + std::to_string(ev.y) +
            ",\"button\":\"" + jsonEscape(ev.button) + "\"" +
            ",\"deltaY\":" + std::to_string(ev.deltaY) +
            ",\"key\":\"" + jsonEscape(ev.key) + "\"" +
            ",\"keyCode\":" + std::to_string(ev.keyCode) +
            ",\"text\":\"" + jsonEscape(ev.text) + "\"}\n";
        if (!writeFdAll(toChild[1], j.data(), j.size())) {
          childEnded = true;
          break;
        }
      }

      struct pollfd pfd{fromChild[0], POLLIN | POLLHUP | POLLERR, 0};
      int pr = ::poll(&pfd, 1, 50);
      if (pr > 0 && (pfd.revents & (POLLIN | POLLHUP))) {
        while (true) {
          ssize_t n = ::read(fromChild[0], tmp, sizeof(tmp));
          if (n > 0) {
            if (rxBuf.size() + static_cast<size_t>(n) > 16u * 1024u * 1024u) {
              childEnded = true;
              break;
            }
            rxBuf.insert(rxBuf.end(), tmp, tmp + n);
          } else if (n == 0) {
            childEnded = true;
            break;
          } else {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            childEnded = true;
            break;
          }
        }
      } else if (pr > 0 && (pfd.revents & (POLLERR | POLLNVAL))) {
        childEnded = true;
      }

      size_t parseOff = 0;
      while (rxBuf.size() - parseOff >= 12) {
        const uint8_t* p = rxBuf.data() + parseOff;
        uint16_t w = static_cast<uint16_t>((p[4] << 8) | p[5]);
        uint16_t h = static_cast<uint16_t>((p[6] << 8) | p[7]);
        uint32_t plen = (static_cast<uint32_t>(p[8]) << 24) |
            (static_cast<uint32_t>(p[9]) << 16) |
            (static_cast<uint32_t>(p[10]) << 8) |
            static_cast<uint32_t>(p[11]);
        if (plen > 8u * 1024u * 1024u) {
          childEnded = true;
          break;
        }
        if (rxBuf.size() - parseOff < 12u + plen) break;
        const uint8_t* payload = p + 12;
        if (std::memcmp(p, "FRAM", 4) == 0) {
          sendJpegPkt(sid, payload, plen, w, h);
        } else if (std::memcmp(p, "H264", 4) == 0 && plen > 5) {
          bool isKey = (payload[0] & 0x01) != 0;
          bool isHw = (payload[0] & 0x02) != 0;
          uint32_t tsMs = (static_cast<uint32_t>(payload[1]) << 24) |
                          (static_cast<uint32_t>(payload[2]) << 16) |
                          (static_cast<uint32_t>(payload[3]) << 8) |
                          static_cast<uint32_t>(payload[4]);
          sendVideoPkt(sid, 1, payload + 5, plen - 5, w, h, isKey, isHw, tsMs);
        } else if (std::memcmp(p, "VVID", 4) == 0 && plen > 6) {
          uint8_t cid = payload[0];
          bool isKey = (payload[1] & 0x01) != 0;
          bool isHw = (payload[1] & 0x02) != 0;
          uint32_t tsMs = (static_cast<uint32_t>(payload[2]) << 24) |
                          (static_cast<uint32_t>(payload[3]) << 16) |
                          (static_cast<uint32_t>(payload[4]) << 8) |
                          static_cast<uint32_t>(payload[5]);
          if (cid >= 1 && cid <= 3) {
            sendVideoPkt(sid, cid, payload + 6, plen - 6, w, h, isKey, isHw, tsMs);
          }
        } else if (std::memcmp(p, "DISP", 4) == 0) {
          cachedDisplaysJson.assign(reinterpret_cast<const char*>(payload), plen);
          cachedActiveMon = static_cast<int>(w);
          sendStatus(sid, "active", "Interactive Linux Wayland Desktop Capture active (Portal/PipeWire)", "", cachedDisplaysJson, cachedActiveMon);
        } else if (std::memcmp(p, "STAT", 4) == 0) {
          std::string stStr(reinterpret_cast<const char*>(payload), plen);
          size_t bar = stStr.find('|');
          std::string stName = (bar != std::string::npos) ? stStr.substr(0, bar) : stStr;
          std::string stDetail = (bar != std::string::npos) ? stStr.substr(bar + 1) : "";
          sendStatus(sid, stName, stDetail, "", cachedDisplaysJson, cachedDisplaysJson.empty() ? -2 : cachedActiveMon);
        }
        parseOff += 12u + plen;
      }
      if (parseOff > 0) {
        rxBuf.erase(rxBuf.begin(), rxBuf.begin() + static_cast<ptrdiff_t>(parseOff));
      }
    }

    const std::string stopLine = "{\"type\":\"stop\"}\n";
    writeFdAll(toChild[1], stopLine.data(), stopLine.size());
    ::close(toChild[1]);
    ::close(fromChild[0]);

    bool reaped = false;
    for (int i = 0; i < 24; ++i) {
      int st = 0;
      pid_t r = ::waitpid(pid, &st, WNOHANG);
      if (r == pid || r < 0) {
        reaped = true;
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if (!reaped) {
      terminateProcessGroup(pid, true);
    }
  }

  static void detectActiveLinuxX11(std::string& outDisplay, std::string& outXauth) {
    const char* curDisp = ::getenv("DISPLAY");
    if (curDisp && curDisp[0] != '\0') outDisplay = curDisp;
    const char* curAuth = ::getenv("XAUTHORITY");
    if (curAuth && curAuth[0] != '\0' && fileExists(curAuth)) outXauth = curAuth;

    if (outDisplay.empty()) {
      DIR* d = ::opendir("/tmp/.X11-unix");
      if (d) {
        struct dirent* ent;
        while ((ent = ::readdir(d)) != nullptr) {
          if (ent->d_name[0] == 'X' && std::isdigit(static_cast<unsigned char>(ent->d_name[1]))) {
            int n = std::atoi(ent->d_name + 1);
            if (n < 90) {
              outDisplay = ":" + std::string(ent->d_name + 1);
              break;
            }
          }
        }
        ::closedir(d);
      }
    }

    if (outXauth.empty()) {
      std::vector<std::string> cands = {"/root/.Xauthority"};
      DIR* ru = ::opendir("/run/user");
      if (ru) {
        struct dirent* ue;
        while ((ue = ::readdir(ru)) != nullptr) {
          if (ue->d_name[0] == '.') continue;
          cands.push_back(std::string("/run/user/") + ue->d_name + "/gdm/Xauthority");
          cands.push_back(std::string("/run/user/") + ue->d_name + "/.Xauthority");
          cands.push_back(std::string("/run/user/") + ue->d_name + "/Xauthority");
        }
        ::closedir(ru);
      }
      DIR* hd = ::opendir("/home");
      if (hd) {
        struct dirent* he;
        while ((he = ::readdir(hd)) != nullptr) {
          if (he->d_name[0] == '.') continue;
          cands.push_back(std::string("/home/") + he->d_name + "/.Xauthority");
        }
        ::closedir(hd);
      }
      for (const auto& c : cands) {
        if (fileExists(c)) {
          outXauth = c;
          break;
        }
      }
    }
  }

  static const char* mapKeyToX11KeysymName(const std::string& key, bool* outNeedsShift = nullptr) {
    if (outNeedsShift) *outNeedsShift = false;
    if (key == "Enter") return "Return";
    if (key == "Backspace") return "BackSpace";
    if (key == "Tab") return "Tab";
    if (key == "Escape") return "Escape";
    if (key == "Delete") return "Delete";
    if (key == "Insert") return "Insert";
    if (key == "Home") return "Home";
    if (key == "End") return "End";
    if (key == "PageUp") return "Page_Up";
    if (key == "PageDown") return "Page_Down";
    if (key == "CapsLock") return "Caps_Lock";
    if (key == "PrintScreen") return "Print";
    if (key == "ArrowUp") return "Up";
    if (key == "ArrowDown") return "Down";
    if (key == "ArrowLeft") return "Left";
    if (key == "ArrowRight") return "Right";
    if (key == " ") return "space";
    if (key == "Control") return "Control_L";
    if (key == "Alt") return "Alt_L";
    if (key == "Shift") return "Shift_L";
    if (key == "Meta" || key == "Super" || key == "Super_L") return "Super_L";
    if (key == "F1") return "F1";
    if (key == "F2") return "F2";
    if (key == "F3") return "F3";
    if (key == "F4") return "F4";
    if (key == "F5") return "F5";
    if (key == "F6") return "F6";
    if (key == "F7") return "F7";
    if (key == "F8") return "F8";
    if (key == "F9") return "F9";
    if (key == "F10") return "F10";
    if (key == "F11") return "F11";
    if (key == "F12") return "F12";
    if (key == "-") return "minus";
    if (key == "=") return "equal";
    if (key == ".") return "period";
    if (key == ",") return "comma";
    if (key == "/") return "slash";
    if (key == ";") return "semicolon";
    if (key == "'") return "apostrophe";
    if (key == "[") return "bracketleft";
    if (key == "]") return "bracketright";
    if (key == "\\") return "backslash";
    if (key == "`") return "grave";
    if (key.size() == 1) {
      if (outNeedsShift && (std::isupper(static_cast<unsigned char>(key[0])) ||
          std::strchr("!@#$%^&*()_+{}|:\"<>?~", key[0]) != nullptr)) {
        *outNeedsShift = true;
      }
      switch (key[0]) {
        case '!': return "exclam";
        case '@': return "at";
        case '#': return "numbersign";
        case '$': return "dollar";
        case '%': return "percent";
        case '^': return "asciicircum";
        case '&': return "ampersand";
        case '*': return "asterisk";
        case '(': return "parenleft";
        case ')': return "parenright";
        case '_': return "underscore";
        case '+': return "plus";
        case '{': return "braceleft";
        case '}': return "braceright";
        case '|': return "bar";
        case ':': return "colon";
        case '"': return "quotedbl";
        case '<': return "less";
        case '>': return "greater";
        case '?': return "question";
        case '~': return "asciitilde";
        default: break;
      }
    }
    return nullptr;
  }
#endif

  static uint64_t computeFrameFnv1aSample(const uint8_t* data, size_t totalBytes) {
    if (!data || totalBytes == 0) return 0;
    uint64_t h = 14695981039346656037ULL;
    size_t step = totalBytes > 16384 ? (totalBytes / 4096) : 16;
    if (step < 1) step = 1;
    for (size_t i = 0; i < totalBytes; i += step) {
      h ^= static_cast<uint64_t>(data[i]);
      h *= 1099511628211ULL;
    }
    return h;
  }

#ifndef __APPLE__
  static std::string readLinuxX11Clipboard(
      const std::string& dispStr,
      const std::string& xauthPath) {
    if (dispStr.empty()) return "";
    std::string envPrefix = "DISPLAY='" + dispStr + "' ";
    if (!xauthPath.empty()) envPrefix += "XAUTHORITY='" + xauthPath + "' ";
    std::string cmds[] = {
      envPrefix + "xclip -o -selection clipboard 2>/dev/null",
      envPrefix + "xsel -ob 2>/dev/null",
      "wl-paste --no-newline 2>/dev/null"
    };
    for (const auto& cmd : cmds) {
      FILE* fp = ::popen(cmd.c_str(), "r");
      if (!fp) continue;
      std::string out;
      char buf[1024];
      while (size_t n = std::fread(buf, 1, sizeof(buf), fp)) {
        out.append(buf, n);
        if (out.size() >= 65536) { out.resize(65536); break; }
      }
      int rc = ::pclose(fp);
      if (rc == 0 && !out.empty()) return out;
    }
    return "";
  }

  static void sendLinuxX11Clipboard(
      const std::string& text,
      const std::string& dispStr,
      const std::string& xauthPath) {
    if (text.empty() || dispStr.empty()) return;
    std::string tool = findBinaryInPath({"xclip"});
    bool isXclip = !tool.empty();
    if (!isXclip) tool = findBinaryInPath({"xsel"});
    if (tool.empty()) return;

    std::map<std::string, std::string> envOverrides;
    std::vector<std::string> unsetKeys;
    envOverrides["DISPLAY"] = dispStr;
    if (!xauthPath.empty()) envOverrides["XAUTHORITY"] = xauthPath;
    else unsetKeys.push_back("XAUTHORITY");
    std::vector<std::string> envStorage;
    std::vector<char*> envPtrs;
    buildMergedEnv(envOverrides, envStorage, envPtrs, unsetKeys);

    int pfd[2]{-1, -1};
    if (::pipe(pfd) != 0) return;
    setFdCloexec(pfd[0]);
    setFdCloexec(pfd[1]);
    pid_t pid = ::fork();
    if (pid == 0) {
      ::dup2(pfd[0], STDIN_FILENO);
      int dn = ::open("/dev/null", O_WRONLY);
      if (dn >= 0) { ::dup2(dn, STDOUT_FILENO); ::dup2(dn, STDERR_FILENO); }
      closeAllFdsFrom(STDERR_FILENO + 1);
      if (isXclip) {
        const char* argv[] = {tool.c_str(), "-selection", "clipboard", nullptr};
        ::execve(tool.c_str(), const_cast<char* const*>(argv), envPtrs.data());
      } else {
        const char* argv[] = {tool.c_str(), "--clipboard", "--input", nullptr};
        ::execve(tool.c_str(), const_cast<char* const*>(argv), envPtrs.data());
      }
      ::_exit(127);
    }
    ::close(pfd[0]);
    if (pid > 0) {
      writeFdAll(pfd[1], text.data(), text.size());
      ::close(pfd[1]);
      bool reaped = false;
      for (int i = 0; i < 20; ++i) {
        int st = 0;
        pid_t r = ::waitpid(pid, &st, WNOHANG);
        if (r == pid || r < 0) { reaped = true; break; }
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
      }
      if (!reaped) {
        ::kill(pid, SIGTERM);
        int st = 0;
        for (int i = 0; i < 10; ++i) {
          pid_t r = ::waitpid(pid, &st, WNOHANG);
          if (r == pid || r < 0) { reaped = true; break; }
          std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        if (!reaped) {
          ::kill(pid, SIGKILL);
          ::waitpid(pid, &st, 0);
        }
      }
    } else {
      ::close(pfd[1]);
    }
  }
#endif

  void runLoop() {
    std::string sid = sessionId;
    bool isGhost = (mode == "ghost");

#ifdef __APPLE__
    if (isGhost) {
      int masterFd = -1;
      bool hasZsh = (::access("/bin/zsh", X_OK) == 0);
      const char* sh = hasZsh ? "/bin/zsh" : "/bin/sh";
      std::map<std::string, std::string> envOverrides;
      envOverrides["TERM"] = "dumb";
      envOverrides["PROMPT"] = "vitrine-ghost> ";
      envOverrides["RPROMPT"] = "";
      envOverrides["NO_COLOR"] = "1";
      std::vector<std::string> envStorage;
      std::vector<char*> envPtrs;
      buildMergedEnv(envOverrides, envStorage, envPtrs);
      const char* zshArgv[] = {sh, "-f", "-o", "NO_ZLE", "-o", "NO_PROMPT_SP", "-i", nullptr};
      const char* shArgv[] = {sh, "-i", nullptr};

      pid_t ptyPid = ::forkpty(&masterFd, nullptr, nullptr, nullptr);
      if (ptyPid == 0) {
        closeAllFdsFrom(STDERR_FILENO + 1);
        ::execve(sh, const_cast<char* const*>(hasZsh ? zshArgv : shArgv), envPtrs.data());
        ::_exit(127);
      }
      if (masterFd >= 0) {
        setFdCloexec(masterFd);
        ::fcntl(masterFd, F_SETFL, O_NONBLOCK);
      }

      std::vector<std::string> scrollback = {
        "macOS Ghost Backstage Pty Session Active",
        "Type commands or click Quick Launch to run tools silently."
      };
      std::string curLine;
      enum class EscState { Text, EscStart, Csi, Osc, OscEsc, SkipOne } escState = EscState::Text;
      const int gw = (maxWidth.load() >= 1280) ? 1280 : 960;
      const int gh = (gw == 1280) ? 720 : 540;
      if (masterFd >= 0) {
        struct winsize wsz{};
        wsz.ws_col = static_cast<unsigned short>(std::max(40, (gw - 24) / 12));
        wsz.ws_row = static_cast<unsigned short>(std::max(12, (gh - 44) / 18));
        ::ioctl(masterFd, TIOCSWINSZ, &wsz);
      }
      std::vector<uint8_t> rgbBuf;
      sendStatus(sid, "active", "macOS Ghost Backstage PTY visual canvas active (zero user interruption)");

      while (!stopReq && wsPtr && wsPtr->connected) {
        bool dirty = false;
        std::vector<std::string> cmds;
        std::vector<InboundEv> evs;
        {
          std::lock_guard<std::mutex> lk(queueMtx);
          cmds.swap(pendingLaunches);
          pendingInitialGhostApp = false;
          evs.swap(inputEvents);
        }

        if (masterFd >= 0) {
          for (const auto& c : cmds) {
            std::string runStr = c;
            if (c == "terminal") runStr = "uname -a; sw_vers; whoami";
            else if (c == "cmd") runStr = "ls -la";
            runStr += "\n";
            writeFdAll(masterFd, runStr.data(), runStr.size());
          }
          for (const auto& ev : evs) {
            if ((ev.kind == "clipboard" || ev.kind == "text_input") && !ev.text.empty()) {
              writeFdAll(masterFd, ev.text.data(), ev.text.size());
            } else if (ev.kind == "send_combo") {
              if (ev.text == "ctrl_c") writeFdAll(masterFd, "\x03", 1);
              else if (ev.text == "ctrl_d") writeFdAll(masterFd, "\x04", 1);
            } else if (ev.kind == "key_down" || ev.kind == "key_tap") {
              if (ev.key == "Enter") writeFdAll(masterFd, "\n", 1);
              else if (ev.key == "Backspace") writeFdAll(masterFd, "\b", 1);
              else if (ev.key == "Tab") writeFdAll(masterFd, "\t", 1);
              else if (ev.key == "Escape") writeFdAll(masterFd, "\x1b", 1);
              else if (ev.key == "ArrowUp") writeFdAll(masterFd, "\x1b[A", 3);
              else if (ev.key == "ArrowDown") writeFdAll(masterFd, "\x1b[B", 3);
              else if (ev.key == "ArrowRight") writeFdAll(masterFd, "\x1b[C", 3);
              else if (ev.key == "ArrowLeft") writeFdAll(masterFd, "\x1b[D", 3);
              else if (ev.key == "Home") writeFdAll(masterFd, "\x1b[H", 3);
              else if (ev.key == "End") writeFdAll(masterFd, "\x1b[F", 3);
              else if (ev.key == "Delete") writeFdAll(masterFd, "\x1b[3~", 4);
              else if (ev.ctrl && ev.key.size() == 1) {
                unsigned char c = static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(ev.key[0])));
                if (c >= 'a' && c <= 'z') {
                  char ctrlCh = static_cast<char>(c - 'a' + 1);
                  writeFdAll(masterFd, &ctrlCh, 1);
                }
              } else if (ev.key.size() == 1) {
                writeFdAll(masterFd, ev.key.data(), 1);
              }
            }
          }

          char rbuf[4096];
          ssize_t rn;
          while ((rn = ::read(masterFd, rbuf, sizeof(rbuf))) > 0) {
            dirty = true;
            for (ssize_t k = 0; k < rn; ++k) {
              unsigned char uch = static_cast<unsigned char>(rbuf[k]);
              char ch = static_cast<char>(uch);
              if (escState == EscState::EscStart) {
                if (ch == '[') escState = EscState::Csi;
                else if (ch == ']') escState = EscState::Osc;
                else if (ch == '(' || ch == ')' || ch == '*' || ch == '+' || ch == '#') escState = EscState::SkipOne;
                else escState = EscState::Text;
                continue;
              }
              if (escState == EscState::SkipOne) {
                escState = EscState::Text;
                continue;
              }
              if (escState == EscState::Csi) {
                if (uch >= 0x40 && uch <= 0x7E) escState = EscState::Text;
                continue;
              }
              if (escState == EscState::Osc) {
                if (uch == 0x07) escState = EscState::Text;
                else if (uch == 0x1B) escState = EscState::OscEsc;
                continue;
              }
              if (escState == EscState::OscEsc) {
                escState = (ch == '\\') ? EscState::Text : EscState::Osc;
                continue;
              }
              if (uch == 0x1B) { escState = EscState::EscStart; continue; }
              if (ch == '\r') continue;
              if (ch == '\n') {
                scrollback.push_back(curLine);
                curLine.clear();
                if (scrollback.size() > 80) scrollback.erase(scrollback.begin());
              } else if (ch == '\b' || uch == 0x7F) {
                if (!curLine.empty()) curLine.pop_back();
              } else if (uch >= 0x20 && uch <= 0x7E) {
                curLine.push_back(ch);
              }
            }
          }
        }

        if (dirty || scrollback.size() <= 2) {
          std::vector<std::string> dispLines = scrollback;
          if (!curLine.empty()) dispLines.push_back(curLine + "_");
          renderMacGhostConsole(dispLines, gw, gh, rgbBuf);
          std::vector<uint8_t> jpeg;
          if (vitrine_posix_jpeg::encodePixelBufferToJpeg(rgbBuf.data(), gw, gh, gw * 4, 4, true, quality.load(), jpeg)) {
            sendJpegPkt(sid, jpeg.data(), jpeg.size(), gw, gh);
          }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(140));
      }

      if (masterFd >= 0) ::close(masterFd);
      if (ptyPid > 0) {
        terminateProcessGroup(ptyPid, true);
      }
      return;
    }

    // macOS Interactive Remote Control via GUI LaunchAgent ScreenCaptureKit UNIX socket + CGEventPost input injection
    std::vector<MacDisplayMeta> macDisps = enumerateMacDisplays();
    std::string macDispsJson = buildMacDisplaysJson(macDisps);
    auto resolveActiveMacDispIdx = [&]() -> int {
      int reqIdx = selectedMonitorIndex.load();
      if (reqIdx >= 0 && reqIdx < static_cast<int>(macDisps.size())) return reqIdx;
      return 0;
    };
    int curMacDispIdx = resolveActiveMacDispIdx();
    int lastFrameW = (!macDisps.empty()) ? macDisps[static_cast<size_t>(curMacDispIdx)].pxW : 1280;
    int lastFrameH = (!macDisps.empty()) ? macDisps[static_cast<size_t>(curMacDispIdx)].pxH : 720;
    std::string helperBin = findMacHelperBinary();
    std::string macCapDir;
    bool macAsConsole = false;
    uid_t macConsoleUid = 0;
    gid_t macConsoleGid = 0;

    auto isLowerHex64 = [](const std::string& s) -> bool {
      if (s.size() != 64) return false;
      for (unsigned char ch : s) {
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
      }
      return true;
    };

    auto prepareMacPrivacyLine = [&](JsonVal rawMsgCopy) -> std::string {
      JsonVal msgCopy = rawMsgCopy;
      if (msgCopy.type != JsonVal::J_OBJ) return "{\"type\":\"set_privacy_mode\",\"blockInput\":false,\"blankScreen\":false}\n";
      // Strip any caller-supplied holdTheme.localVideoPath before resolving from trusted local cache
      if (const JsonVal* rawTh = msgCopy.get("holdTheme"); rawTh && rawTh->type == JsonVal::J_OBJ && rawTh->get("localVideoPath")) {
        JsonVal thClean;
        thClean.type = JsonVal::J_OBJ;
        for (const auto& kv : rawTh->objVal) {
          if (kv.first == "localVideoPath") continue;
          thClean.setObj(kv.first, kv.second);
        }
        msgCopy.setObj("holdTheme", std::move(thClean));
      }
      bool blank = msgCopy.getBool("blankScreen", false);
      const JsonVal* th = msgCopy.get("holdTheme");
      if (blank && th && th->type == JsonVal::J_OBJ &&
          toLowerAscii(trimStr(th->getStr("mode", ""))) == "video" &&
          !macCapDir.empty() && !serverUrl.empty()) {
        std::string videoUrl = trimStr(th->getStr("videoUrl", ""));
        std::string videoSha = toLowerAscii(trimStr(th->getStr("videoSha256", "")));
        if (videoUrl.rfind("/", 0) == 0 && isLowerHex64(videoSha)) {
          std::string hintName = toLowerAscii(trimStr(th->getStr("videoFilename", videoUrl)));
          std::string ext = (hintName.size() >= 5 && hintName.compare(hintName.size() - 5, 5, ".webm") == 0) ? ".webm" : ".mp4";
          std::string targetPath = macCapDir + "/hold-theme-" + videoSha + ext;
          auto verifyCachedFile = [&](const std::string& p) -> bool {
            int rfd = ::open(p.c_str(), O_RDONLY | O_NOFOLLOW);
            if (rfd < 0) return false;
            std::string raw;
            char buf[65536];
            ssize_t n = 0;
            bool okRead = true;
            while ((n = ::read(rfd, buf, sizeof(buf))) > 0) {
              if (raw.size() + static_cast<size_t>(n) > 32U * 1024U * 1024U) {
                okRead = false;
                break;
              }
              raw.append(buf, static_cast<size_t>(n));
            }
            if (n < 0) okRead = false;
            ::close(rfd);
            if (!okRead || raw.empty()) return false;
            std::string got;
            return sha256DigestHex(reinterpret_cast<const uint8_t*>(raw.data()), raw.size(), got) &&
                   toLowerAscii(got) == videoSha;
          };
          bool ok = verifyCachedFile(targetPath);
          if (!ok) {
            std::string base = serverUrl;
            while (!base.empty() && base.back() == '/') base.pop_back();
            HttpResponse dl = httpGetBinary(base + videoUrl, {{"x-vitrine-agent-token", agentToken}}, allowSelfSignedTls, 25000);
            if (dl.statusCode == 200 && !dl.body.empty()) {
              std::string got;
              if (sha256DigestHex(reinterpret_cast<const uint8_t*>(dl.body.data()), dl.body.size(), got) &&
                  toLowerAscii(got) == videoSha) {
                std::string tmpPath = targetPath + ".tmp";
                int fd = ::open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
                if (fd >= 0) {
                  bool wrOk = writeFdAll(fd, dl.body.data(), dl.body.size());
                  ::close(fd);
                  if (wrOk && ::rename(tmpPath.c_str(), targetPath.c_str()) == 0) {
                    if (macAsConsole && macConsoleUid != 0) (void)::chown(targetPath.c_str(), macConsoleUid, macConsoleGid);
                    ::chmod(targetPath.c_str(), 0644);
                    ok = true;
                  } else {
                    ::unlink(tmpPath.c_str());
                  }
                }
              }
            }
          }
          if (ok) {
            JsonVal thCopy = *th;
            JsonVal lv;
            lv.type = JsonVal::J_STR;
            lv.strVal = targetPath;
            thCopy.setObj("localVideoPath", std::move(lv));
            msgCopy.setObj("holdTheme", std::move(thCopy));
          }
        }
      }
      return serializeJson(msgCopy) + "\n";
    };

    auto pumpFramedMacStream = [&](int streamFd, bool bidirectional, int noFrameTimeoutMs, const char* activeDetail) -> bool {
      std::vector<uint8_t> rxStream;
      size_t rxHead = 0;
      rxStream.reserve(256 * 1024);
      auto startedAt = std::chrono::steady_clock::now();
      bool gotFirstFrame = false;
      bool helperHandlesInput = false;
      ::fcntl(streamFd, F_SETFL, O_NONBLOCK);
      sendStatus(sid, "active", activeDetail, "", macDispsJson, curMacDispIdx);

      int lastSentFps = targetFps.load();
      int lastSentMaxW = maxWidth.load();
      int lastSentQual = quality.load();
      int lastSentMon = selectedMonitorIndex.load();
      bool lastSentH264 = (activeCodecId.load() == 1);
      bool lastSentCursor = showRemoteCursor.load();

      while (!stopReq && wsPtr && wsPtr->connected) {
        int nFps = targetFps.load();
        int nMaxW = maxWidth.load();
        int nQual = quality.load();
        int nMon = selectedMonitorIndex.load();
        bool nH264 = (activeCodecId.load() == 1);
        bool nCursor = showRemoteCursor.load();
        bool cursorChanged = (nCursor != lastSentCursor);
        bool codecChanged = (nH264 != lastSentH264);
        bool forceKey = forceH264Keyframe.exchange(false);
        bool qChanged = macQualityUpdateRequested.exchange(false) || (nFps != lastSentFps) || (nMaxW != lastSentMaxW) || (nQual != lastSentQual);
        bool mChanged = monitorSwitchRequested.exchange(false) || (nMon != lastSentMon);
        if (qChanged || mChanged || codecChanged || forceKey || cursorChanged) {
          lastSentFps = nFps;
          lastSentMaxW = nMaxW;
          lastSentQual = nQual;
          lastSentMon = nMon;
          lastSentH264 = nH264;
          lastSentCursor = nCursor;
          curMacDispIdx = resolveActiveMacDispIdx();
          if (bidirectional) {
            if (cursorChanged) {
              std::string curCtl = std::string("{\"type\":\"set_cursor_options\",\"showRemoteCursor\":") + (lastSentCursor ? "true" : "false") + "}\n";
              if (!writeFdAll(streamFd, curCtl.data(), curCtl.size())) break;
            }
            if (codecChanged) {
              std::string cCtl = std::string("{\"type\":\"set_codec\",\"codec\":\"") + (lastSentH264 ? "h264" : "jpeg") + "\"}\n";
              if (!writeFdAll(streamFd, cCtl.data(), cCtl.size())) break;
            }
            if (forceKey && lastSentH264) {
              std::string kCtl = "{\"type\":\"request_keyframe\"}\n";
              if (!writeFdAll(streamFd, kCtl.data(), kCtl.size())) break;
            }
            if (qChanged || mChanged) {
              std::string ctl = "{\"type\":\"set_quality\",\"fps\":" + std::to_string(lastSentFps) +
                  ",\"maxWidth\":" + std::to_string(lastSentMaxW) +
                  ",\"quality\":" + std::to_string(lastSentQual) +
                  ",\"monitorIndex\":" + std::to_string(curMacDispIdx) + "}\n";
              if (!writeFdAll(streamFd, ctl.data(), ctl.size())) break;
              if (mChanged) sendStatus(sid, "active", activeDetail, "", macDispsJson, curMacDispIdx);
            }
          } else if (qChanged || mChanged || codecChanged || cursorChanged) {
            // Restart pipe helper cleanly when settings or monitor changed
            break;
          }
        }
        if (bidirectional && privacyUpdateRequested.exchange(false)) {
          JsonVal pvMsg;
          {
            std::lock_guard<std::mutex> lk(queueMtx);
            pvMsg = pendingPrivacyMsg;
          }
          std::string pLine = prepareMacPrivacyLine(std::move(pvMsg));
          if (!writeFdAll(streamFd, pLine.data(), pLine.size())) break;
        }

        const CGRect* activeBounds = (!macDisps.empty() && curMacDispIdx >= 0 && curMacDispIdx < static_cast<int>(macDisps.size()))
            ? &macDisps[static_cast<size_t>(curMacDispIdx)].bounds : nullptr;

        std::vector<InboundEv> evs;
        {
          std::lock_guard<std::mutex> lk(queueMtx);
          evs.swap(inputEvents);
        }
        for (const auto& ev : evs) {
          if (bidirectional && helperHandlesInput) {
            std::string evLine = "{\"type\":\"input\",\"kind\":\"" + jsonEscape(ev.kind) +
                "\",\"x\":" + std::to_string(ev.x) +
                ",\"y\":" + std::to_string(ev.y) +
                ",\"fbW\":" + std::to_string(lastFrameW) +
                ",\"fbH\":" + std::to_string(lastFrameH) +
                ",\"button\":\"" + jsonEscape(ev.button) + "\"" +
                ",\"deltaY\":" + std::to_string(ev.deltaY) +
                ",\"key\":\"" + jsonEscape(ev.key) + "\"" +
                ",\"keyCode\":" + std::to_string(ev.keyCode) +
                ",\"text\":\"" + jsonEscape(ev.text) + "\"" +
                ",\"ctrl\":" + (ev.ctrl ? "true" : "false") +
                ",\"shift\":" + (ev.shift ? "true" : "false") +
                ",\"alt\":" + (ev.alt ? "true" : "false") +
                ",\"meta\":" + (ev.meta ? "true" : "false") + "}\n";
            if (!writeFdAll(streamFd, evLine.data(), evLine.size())) {
              return gotFirstFrame;
            }
          } else {
            injectMacOsInput(ev, lastFrameW, lastFrameH, activeBounds);
          }
        }

        struct pollfd pfd{};
        pfd.fd = streamFd;
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, 20);
        if (pr > 0) {
          bool streamEof = false;
          if (pfd.revents & POLLIN) {
            uint8_t tmp[65536];
            while (true) {
              ssize_t n = ::read(streamFd, tmp, sizeof(tmp));
              if (n > 0) {
                if (rxStream.size() + static_cast<size_t>(n) > 32u * 1024u * 1024u) {
                  streamEof = true;
                  break;
                }
                rxStream.insert(rxStream.end(), tmp, tmp + n);
              } else if (n == 0) {
                streamEof = true;
                break;
              } else {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                streamEof = true;
                break;
              }
            }
            auto compactRx = [&]() {
              if (rxHead >= rxStream.size()) {
                rxStream.clear();
                rxHead = 0;
              } else if (rxHead >= 65536) {
                rxStream.erase(rxStream.begin(), rxStream.begin() + static_cast<std::ptrdiff_t>(rxHead));
                rxHead = 0;
              }
            };
            while (rxStream.size() - rxHead >= 4) {
              const uint8_t* base = rxStream.data() + rxHead;
              uint32_t flen = (static_cast<uint32_t>(base[0]) << 24) |
                              (static_cast<uint32_t>(base[1]) << 16) |
                              (static_cast<uint32_t>(base[2]) << 8) |
                              static_cast<uint32_t>(base[3]);
              if (flen == 0 || flen > 16u * 1024u * 1024u) {
                rxStream.clear();
                rxHead = 0;
                streamEof = true;
                break;
              }
              if (rxStream.size() - rxHead < 4u + flen) break;
              if (flen == 8 && std::memcmp(base + 4, "VCAP:IN1", 8) == 0) {
                helperHandlesInput = true;
                rxHead += 12u;
                compactRx();
                continue;
              }
              if (flen >= 13 && std::memcmp(base + 4, "VH26", 4) == 0) {
                const uint8_t* vh = base + 4;
                bool isKey = (vh[4] & 0x01) != 0;
                int vw = (static_cast<int>(vh[5]) << 8) | static_cast<int>(vh[6]);
                int vht = (static_cast<int>(vh[7]) << 8) | static_cast<int>(vh[8]);
                uint32_t tsMs = (static_cast<uint32_t>(vh[9]) << 24) |
                                (static_cast<uint32_t>(vh[10]) << 16) |
                                (static_cast<uint32_t>(vh[11]) << 8) |
                                static_cast<uint32_t>(vh[12]);
                if (vw > 0 && vht > 0) {
                  lastFrameW = vw;
                  lastFrameH = vht;
                }
                if (flen > 13) {
                  sendH264Pkt(sid, vh + 13, flen - 13, lastFrameW, lastFrameH, isKey, tsMs);
                }
                gotFirstFrame = true;
                rxHead += 4u + flen;
                compactRx();
                continue;
              }
              int fw = lastFrameW, fh = lastFrameH;
              if (parseJpegSofDimensions(base + 4, flen, fw, fh)) {
                lastFrameW = fw;
                lastFrameH = fh;
              }
              sendJpegPkt(sid, base + 4, flen, lastFrameW, lastFrameH);
              gotFirstFrame = true;
              rxHead += 4u + flen;
              compactRx();
            }
          }
          if (streamEof || (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))) break;
        }

        if (!gotFirstFrame &&
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - startedAt).count() > noFrameTimeoutMs) {
          break;
        }
      }
      if (bidirectional) {
        const std::string resetLine = "{\"type\":\"set_privacy_mode\",\"blockInput\":false,\"blankScreen\":false}\n";
        (void)writeFdAll(streamFd, resetLine.data(), resetLine.size());
      }
      return gotFirstFrame;
    };

    if (!helperBin.empty()) {
      size_t sl = helperBin.rfind('/');
      std::string helperDir = (sl != std::string::npos) ? helperBin.substr(0, sl) : "";
      if (!helperDir.empty()) {
        std::string trayDir = helperDir + "/tray";
        ensureDir(trayDir, 0755);
        uid_t cUid = 0;
        bool asConsole = (::geteuid() == 0) && detectActiveMacConsoleUid(cUid);
        gid_t cGid = 0;
        if (asConsole) {
          struct passwd* pw = ::getpwuid(cUid);
          if (pw) cGid = pw->pw_gid;
        }
        uid_t sockUid = asConsole ? cUid : ::geteuid();
        std::string capDir = "/tmp/vt-cap-" + std::to_string(static_cast<unsigned long>(sockUid));
        std::string fallbackCapDir = "/var/run/vitrine-cap-" + std::to_string(static_cast<unsigned long>(sockUid));
        macAsConsole = asConsole;
        macConsoleUid = cUid;
        macConsoleGid = cGid;
        auto tryPrepareCapDir = [&](const std::string& dir) -> bool {
          if (::mkdir(dir.c_str(), 0755) == 0 || errno == EEXIST) {
            int capDfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            if (capDfd >= 0) {
              struct stat dst{};
              bool ok = (::fstat(capDfd, &dst) == 0 && S_ISDIR(dst.st_mode) && dst.st_uid == ::geteuid());
              if (ok) ::fchmod(capDfd, 0755);
              ::close(capDfd);
              return ok;
            }
          }
          return false;
        };
        bool capDirOk = tryPrepareCapDir(capDir);
        if (!capDirOk && ::geteuid() == 0) {
          capDir = fallbackCapDir;
          capDirOk = tryPrepareCapDir(capDir);
        }
        macCapDir = capDir;
        if (capDirOk) {
          for (int laAttempt = 0; laAttempt < 2 && !stopReq && wsPtr && wsPtr->connected; ++laAttempt) {
            std::string shortSid = sanitizeId(sid, "s", 16);
            std::string sockPath = capDir + "/cap-" + shortSid + ".sock";
            std::string reqPath = trayDir + "/capture-req.json";
            ::unlink(sockPath.c_str());

            int srvFd = ::socket(AF_UNIX, SOCK_STREAM, 0);
            if (srvFd < 0) break;
            setFdCloexec(srvFd);
            struct sockaddr_un addr{};
            addr.sun_family = AF_UNIX;
            bool gotFrames = false;
            if (sockPath.size() < 100 && sockPath.size() < sizeof(addr.sun_path)) {
              std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sockPath.c_str());
              if (::bind(srvFd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0 &&
                  ::listen(srvFd, 2) == 0) {
                struct stat skSt{};
                bool sockOk = (::lstat(sockPath.c_str(), &skSt) == 0 && S_ISSOCK(skSt.st_mode) && !S_ISLNK(skSt.st_mode));
                if (sockOk) {
                  if (asConsole && cUid != 0) (void)::chown(sockPath.c_str(), cUid, cGid);
                  ::chmod(sockPath.c_str(), 0600);

                  std::ostringstream reqJs;
                  reqJs << "{\"sessionId\":\"" << jsonEscape(sid)
                        << "\",\"socket\":\"" << jsonEscape(sockPath)
                        << "\",\"fps\":" << std::max(2, targetFps.load())
                        << ",\"maxWidth\":" << std::max(640, maxWidth.load())
                        << ",\"quality\":" << std::max(30, quality.load())
                        << ",\"monitorIndex\":" << curMacDispIdx
                        << ",\"codec\":\"" << (activeCodecId.load() == 1 ? "h264" : "jpeg")
                        << "\",\"showRemoteCursor\":" << (showRemoteCursor.load() ? "true" : "false") << "}";
                  writeTextFileAtomic(reqPath, reqJs.str(), 0644);

                  int clientFd = -1;
                  auto waitStart = std::chrono::steady_clock::now();
                  while (!stopReq &&
                         std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - waitStart).count() < 3500) {
                    struct pollfd spfd{srvFd, POLLIN, 0};
                    if (::poll(&spfd, 1, 100) > 0 && (spfd.revents & POLLIN)) {
                      int acc = ::accept(srvFd, nullptr, nullptr);
                      if (acc >= 0) {
                        setFdCloexec(acc);
                        uid_t pUid = 0;
                        gid_t pGid = 0;
                        bool peerOk = (::getpeereid(acc, &pUid, &pGid) == 0) &&
                                      (pUid == 0 || (asConsole && pUid == cUid) || (!asConsole && pUid == ::geteuid()));
                        if (peerOk) {
                          clientFd = acc;
                          break;
                        }
                        ::close(acc);
                      }
                    }
                  }
                  ::close(srvFd);
                  srvFd = -1;

                  if (clientFd >= 0) {
                    gotFrames = pumpFramedMacStream(
                        clientFd, true, 4500, "macOS interactive ScreenCaptureKit (LaunchAgent) + CGEventPost stream active");
                    ::close(clientFd);
                  }
                } else {
                  ::close(srvFd);
                  srvFd = -1;
                }
              } else {
                ::close(srvFd);
                srvFd = -1;
              }
            } else {
              ::close(srvFd);
              srvFd = -1;
            }
            ::unlink(reqPath.c_str());
            ::unlink(sockPath.c_str());
            if (stopReq || !wsPtr || !wsPtr->connected) return;
            if (!gotFrames) break;  // Helper could not connect or stream; fall through to subprocess / screencapture fallback
            // LaunchAgent helper disconnected mid-session; brief delay and re-accept once before falling back
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
          }
        }
      }
    }

    while (!helperBin.empty() && !stopReq && wsPtr && wsPtr->connected) {
      int scPipe[2] = {-1, -1};
      if (::pipe(scPipe) != 0) break;
      setFdCloexec(scPipe[0]);
      setFdCloexec(scPipe[1]);
      uid_t cUid = 0;
      bool asConsole = (::geteuid() == 0) && detectActiveMacConsoleUid(cUid);
      std::string uidStr = asConsole ? std::to_string(static_cast<unsigned long>(cUid)) : "";
      std::string fpsArg = std::to_string(std::max(2, targetFps.load()));
      std::string mwArg = std::to_string(std::max(640, maxWidth.load()));
      std::string qArg = std::to_string(std::max(30, quality.load()));
      std::string mArg = std::to_string(curMacDispIdx);
      std::string cArg = (activeCodecId.load() == 1) ? "h264" : "jpeg";

      pid_t helperPid = ::fork();
      if (helperPid == 0) {
        ::dup2(scPipe[1], STDOUT_FILENO);
        int dn = ::open("/dev/null", O_RDWR);
        if (dn >= 0) { ::dup2(dn, STDIN_FILENO); ::dup2(dn, STDERR_FILENO); }
        closeAllFdsFrom(STDERR_FILENO + 1);
        if (asConsole) {
          const char* argv[] = {
            "/bin/launchctl", "asuser", uidStr.c_str(),
            helperBin.c_str(), "--capture-stream", "--fps", fpsArg.c_str(),
            "--max-width", mwArg.c_str(), "--quality", qArg.c_str(),
            "--monitor", mArg.c_str(), "--codec", cArg.c_str(), nullptr
          };
          ::execv("/bin/launchctl", const_cast<char* const*>(argv));
        } else {
          const char* argv[] = {
            helperBin.c_str(), "--capture-stream", "--fps", fpsArg.c_str(),
            "--max-width", mwArg.c_str(), "--quality", qArg.c_str(),
            "--monitor", mArg.c_str(), "--codec", cArg.c_str(), nullptr
          };
          ::execv(helperBin.c_str(), const_cast<char* const*>(argv));
        }
        ::_exit(127);
      }
      ::close(scPipe[1]);
      if (helperPid > 0) {
        bool gotFirstFrame = pumpFramedMacStream(
            scPipe[0], false, 4500, "macOS interactive ScreenCaptureKit + CGEventPost stream active");
        ::close(scPipe[0]);
        ::kill(helperPid, SIGTERM);
        waitOrKillChild(helperPid, 400, false);
        if (stopReq.load() || !wsPtr || !wsPtr->connected.load()) return;
        if (gotFirstFrame) continue;  // restarted due to live quality/monitor change
        break;
      } else {
        ::close(scPipe[0]);
        break;
      }
    }

    // Fallback screencapture CLI loop (still delivers CGEventPost input)
    sendStatus(sid, "active", "macOS interactive screen stream via screencapture + CGEventPost", "", macDispsJson, curMacDispIdx);
    uint64_t lastMacHash = 0;
    int64_t lastMacSentMs = 0;
    while (!stopReq && wsPtr && wsPtr->connected) {
      curMacDispIdx = resolveActiveMacDispIdx();
      if (monitorSwitchRequested.exchange(false)) {
        sendStatus(sid, "active", "macOS interactive screen stream via screencapture + CGEventPost", "", macDispsJson, curMacDispIdx);
      }
      const CGRect* activeBounds = (!macDisps.empty() && curMacDispIdx >= 0 && curMacDispIdx < static_cast<int>(macDisps.size()))
          ? &macDisps[static_cast<size_t>(curMacDispIdx)].bounds : nullptr;

      std::vector<InboundEv> evs;
      {
        std::lock_guard<std::mutex> lk(queueMtx);
        evs.swap(inputEvents);
      }
      for (const auto& ev : evs) {
        injectMacOsInput(ev, lastFrameW, lastFrameH, activeBounds);
      }

      std::string rtRoot = resolveSecureRuntimeRoot();
      if (rtRoot.empty()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1000 / std::max(2, targetFps.load())));
        continue;
      }
      std::string capTpl = rtRoot + "/vitrine-cap-" + sanitizeId(sid, "s", 24) + "-XXXXXX";
      std::vector<char> capBuf(capTpl.begin(), capTpl.end());
      capBuf.push_back('\0');
      int capFd = ::mkstemp(capBuf.data());
      if (capFd >= 0) {
        ::fchmod(capFd, 0600);
        ::close(capFd);
        std::string tmpJpg(capBuf.data());
        uid_t cUid = 0;
        bool asConsole = (::geteuid() == 0) && detectActiveMacConsoleUid(cUid);
        std::string uidStr = asConsole ? std::to_string(static_cast<unsigned long>(cUid)) : "";
        std::string dispNumArg = std::to_string(curMacDispIdx + 1);
        pid_t capPid = ::fork();
        if (capPid == 0) {
          int dn = ::open("/dev/null", O_RDWR);
          if (dn >= 0) {
            ::dup2(dn, STDIN_FILENO);
            ::dup2(dn, STDOUT_FILENO);
            ::dup2(dn, STDERR_FILENO);
          }
          closeAllFdsFrom(STDERR_FILENO + 1);
          if (asConsole) {
            const char* argv[] = {
              "/bin/launchctl", "asuser", uidStr.c_str(),
              "/usr/sbin/screencapture", "-x", "-t", "jpg", "-C", "-D", dispNumArg.c_str(), tmpJpg.c_str(), nullptr
            };
            ::execv("/bin/launchctl", const_cast<char* const*>(argv));
          } else {
            const char* argv[] = {"/usr/sbin/screencapture", "-x", "-t", "jpg", "-C", "-D", dispNumArg.c_str(), tmpJpg.c_str(), nullptr};
            ::execv("/usr/sbin/screencapture", const_cast<char* const*>(argv));
          }
          ::_exit(127);
        }
        int capRc = 1;
        if (capPid > 0) {
          int st = 0;
          bool done = false;
          for (int wi = 0; wi < 200; ++wi) {
            pid_t r = ::waitpid(capPid, &st, WNOHANG);
            if (r == capPid) {
              if (WIFEXITED(st)) capRc = WEXITSTATUS(st);
              done = true;
              break;
            }
            if (r < 0 && errno != EINTR) {
              done = true;
              break;
            }
            if (stopReq.load()) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(40));
          }
          if (!done) {
            ::kill(capPid, SIGTERM);
            waitOrKillChild(capPid, 200, false);
          }
        }
        if (capRc == 0 && fileExists(tmpJpg)) {
          std::ifstream ifs(tmpJpg, std::ios::binary);
          if (ifs) {
            std::vector<uint8_t> jpeg((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            if (!jpeg.empty()) {
              uint64_t h = computeFrameFnv1aSample(jpeg.data(), jpeg.size());
              int64_t nowMs = getMonotonicMs();
              if (h != lastMacHash || (nowMs - lastMacSentMs) >= 1000) {
                parseJpegSofDimensions(jpeg.data(), jpeg.size(), lastFrameW, lastFrameH);
                sendJpegPkt(sid, jpeg.data(), jpeg.size(), lastFrameW, lastFrameH);
                lastMacHash = h;
                lastMacSentMs = nowMs;
              }
            }
          }
        }
        ::unlink(tmpJpg.c_str());
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(1000 / std::max(2, targetFps.load())));
    }
    return;
#else

#ifdef VITRINE_HEADLESS_ONLY
    if (!isGhost) {
      sendStatus(sid, "headless", "Linux Headless Server Agent running without X11 desktop capture. Switch to Ghost Session or Background Shell.");
      while (!stopReq && wsPtr && wsPtr->connected) {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
      }
      return;
    }
#endif

    // Check active Wayland session BEFORE checking/loading libX11.so.6 so pure-Wayland systems work even without X11 libs
    if (!isGhost) {
      uid_t wUid = 0;
      gid_t wGid = 0;
      std::string wUser, wHome, wRt, wDisp, wBus;
      if (detectActiveWaylandConsoleSession(wUid, wGid, wUser, wHome, wRt, wDisp, wBus)) {
        runWaylandPortalLoop(sid);
        return;
      }
    }

    void* hX11 = ::dlopen("libX11.so.6", RTLD_LAZY);
    void* hXtst = ::dlopen("libXtst.so.6", RTLD_LAZY);
    void* hXrandr = ::dlopen("libXrandr.so.2", RTLD_LAZY);
    void* hXfixes = ::dlopen("libXfixes.so.3", RTLD_LAZY);
    if (!hX11) {
      sendStatus(sid, "unavailable", "libX11.so.6 not available on this host; use Background PTY Shell.");
      while (!stopReq && wsPtr && wsPtr->connected) {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
      }
      return;
    }

    typedef int (*FnXErrorHandler)(void*, void*);
    typedef int (*FnXIoErrorHandler)(void*);
    typedef decltype(VitrineX11Fns::open) FnOpen;
    typedef decltype(VitrineX11Fns::close) FnClose;
    typedef decltype(VitrineX11Fns::screen) FnScreen;
    typedef decltype(VitrineX11Fns::root) FnRoot;
    typedef decltype(VitrineX11Fns::width) FnWidth;
    typedef decltype(VitrineX11Fns::height) FnHeight;
    typedef decltype(VitrineX11Fns::getImage) FnGetImg;
    typedef decltype(VitrineX11Fns::destroyImg) FnDestroyImg;
    typedef decltype(VitrineX11Fns::strKeysym) FnStrKs;
    typedef decltype(VitrineX11Fns::keycode) FnKc;
    typedef decltype(VitrineX11Fns::keycodeToKeysym) FnKcToKs;
    typedef decltype(VitrineX11Fns::flush) FnFlush;
    typedef decltype(VitrineX11Fns::setAuth) FnSetAuth;
    typedef decltype(VitrineX11Fns::motion) FnMotion;
    typedef decltype(VitrineX11Fns::button) FnBtn;
    typedef decltype(VitrineX11Fns::key) FnKey;

    VitrineX11Fns xfns{};
    xfns.open = reinterpret_cast<FnOpen>(::dlsym(hX11, "XOpenDisplay"));
    xfns.close = reinterpret_cast<FnClose>(::dlsym(hX11, "XCloseDisplay"));
    xfns.screen = reinterpret_cast<FnScreen>(::dlsym(hX11, "XDefaultScreen"));
    xfns.root = reinterpret_cast<FnRoot>(::dlsym(hX11, "XRootWindow"));
    xfns.width = reinterpret_cast<FnWidth>(::dlsym(hX11, "XDisplayWidth"));
    xfns.height = reinterpret_cast<FnHeight>(::dlsym(hX11, "XDisplayHeight"));
    xfns.getImage = reinterpret_cast<FnGetImg>(::dlsym(hX11, "XGetImage"));
    xfns.destroyImg = reinterpret_cast<FnDestroyImg>(::dlsym(hX11, "XDestroyImage"));
    xfns.strKeysym = reinterpret_cast<FnStrKs>(::dlsym(hX11, "XStringToKeysym"));
    xfns.keycode = reinterpret_cast<FnKc>(::dlsym(hX11, "XKeysymToKeycode"));
    xfns.keycodeToKeysym = reinterpret_cast<FnKcToKs>(::dlsym(hX11, "XKeycodeToKeysym"));
    xfns.flush = reinterpret_cast<FnFlush>(::dlsym(hX11, "XFlush"));
    xfns.setAuth = reinterpret_cast<FnSetAuth>(::dlsym(hX11, "XSetAuthorization"));
    xfns.setErr = reinterpret_cast<decltype(VitrineX11Fns::setErr)>(::dlsym(hX11, "XSetErrorHandler"));
    xfns.setIoErr = reinterpret_cast<decltype(VitrineX11Fns::setIoErr)>(::dlsym(hX11, "XSetIOErrorHandler"));
    xfns.xfree = reinterpret_cast<decltype(VitrineX11Fns::xfree)>(::dlsym(hX11, "XFree"));
    xfns.xfixesGetCursorImage = hXfixes
        ? reinterpret_cast<decltype(VitrineX11Fns::xfixesGetCursorImage)>(::dlsym(hXfixes, "XFixesGetCursorImage"))
        : nullptr;
    xfns.internAtom = reinterpret_cast<decltype(VitrineX11Fns::internAtom)>(::dlsym(hX11, "XInternAtom"));
    xfns.getWindowProperty = reinterpret_cast<decltype(VitrineX11Fns::getWindowProperty)>(::dlsym(hX11, "XGetWindowProperty"));
    xfns.queryTree = reinterpret_cast<decltype(VitrineX11Fns::queryTree)>(::dlsym(hX11, "XQueryTree"));
    xfns.getWindowAttributes = reinterpret_cast<decltype(VitrineX11Fns::getWindowAttributes)>(::dlsym(hX11, "XGetWindowAttributes"));
    xfns.mapRaised = reinterpret_cast<decltype(VitrineX11Fns::mapRaised)>(::dlsym(hX11, "XMapRaised"));
    xfns.setInputFocus = reinterpret_cast<decltype(VitrineX11Fns::setInputFocus)>(::dlsym(hX11, "XSetInputFocus"));
    xfns.getInputFocus = reinterpret_cast<decltype(VitrineX11Fns::getInputFocus)>(::dlsym(hX11, "XGetInputFocus"));
    xfns.sendEvent = reinterpret_cast<decltype(VitrineX11Fns::sendEvent)>(::dlsym(hX11, "XSendEvent"));
    xfns.getWMProtocols = reinterpret_cast<decltype(VitrineX11Fns::getWMProtocols)>(::dlsym(hX11, "XGetWMProtocols"));

    xfns.motion = hXtst ? reinterpret_cast<FnMotion>(::dlsym(hXtst, "XTestFakeMotionEvent")) : nullptr;
    xfns.button = hXtst ? reinterpret_cast<FnBtn>(::dlsym(hXtst, "XTestFakeButtonEvent")) : nullptr;
    xfns.key = hXtst ? reinterpret_cast<FnKey>(::dlsym(hXtst, "XTestFakeKeyEvent")) : nullptr;

    if (hXrandr) {
      xfns.xrrGetResCur = reinterpret_cast<decltype(VitrineX11Fns::xrrGetResCur)>(::dlsym(hXrandr, "XRRGetScreenResourcesCurrent"));
      xfns.xrrGetRes = reinterpret_cast<decltype(VitrineX11Fns::xrrGetRes)>(::dlsym(hXrandr, "XRRGetScreenResources"));
      xfns.xrrFreeRes = reinterpret_cast<decltype(VitrineX11Fns::xrrFreeRes)>(::dlsym(hXrandr, "XRRFreeScreenResources"));
      xfns.xrrGetOut = reinterpret_cast<decltype(VitrineX11Fns::xrrGetOut)>(::dlsym(hXrandr, "XRRGetOutputInfo"));
      xfns.xrrFreeOut = reinterpret_cast<decltype(VitrineX11Fns::xrrFreeOut)>(::dlsym(hXrandr, "XRRFreeOutputInfo"));
      xfns.xrrGetCrtc = reinterpret_cast<decltype(VitrineX11Fns::xrrGetCrtc)>(::dlsym(hXrandr, "XRRGetCrtcInfo"));
      xfns.xrrFreeCrtc = reinterpret_cast<decltype(VitrineX11Fns::xrrFreeCrtc)>(::dlsym(hXrandr, "XRRFreeCrtcInfo"));
      xfns.xrrGetPrimary = reinterpret_cast<decltype(VitrineX11Fns::xrrGetPrimary)>(::dlsym(hXrandr, "XRRGetOutputPrimary"));
    }

    if (!xfns.open || !xfns.close || !xfns.screen || !xfns.root || !xfns.width || !xfns.height || !xfns.getImage) {
      sendStatus(sid, "unavailable", "Required X11 symbols unavailable in libX11.so.6");
      if (hXfixes) ::dlclose(hXfixes);
      if (hXrandr) ::dlclose(hXrandr);
      if (hXtst) ::dlclose(hXtst);
      ::dlclose(hX11);
      return;
    }

    auto fnSetErr = xfns.setErr;
    auto fnSetIoErr = xfns.setIoErr;
    FnXErrorHandler prevErrHandler = fnSetErr ? fnSetErr(vitrineX11ErrorHandler) : nullptr;
    FnXIoErrorHandler prevIoHandler = fnSetIoErr ? fnSetIoErr(vitrineX11IoErrorHandler) : nullptr;
    auto restoreX11Handlers = [&]() {
      g_vitrineX11IoArmed = false;
      if (fnSetErr) fnSetErr(prevErrHandler);
      if (fnSetIoErr) fnSetIoErr(prevIoHandler);
    };
    auto closeX11Libs = [&]() {
      if (hXfixes) ::dlclose(hXfixes);
      if (hXrandr) ::dlclose(hXrandr);
      if (hXtst) ::dlclose(hXtst);
      ::dlclose(hX11);
    };

    static std::mutex s_xauthMtx;
    auto openDisplayWithAuth = [&](const std::string& dispName, const std::string& authProto, const std::vector<uint8_t>& authCookie, bool* outIoErr = nullptr) -> void* {
      std::lock_guard<std::mutex> lk(s_xauthMtx);
      bool dummyIo = false;
      bool* ioPtr = outIoErr ? outIoErr : &dummyIo;
      char protoBuf[64]{};
      int protoLen = 0;
      char ckBuf[256]{};
      int ckLen = 0;
      if (!authProto.empty() && !authCookie.empty()) {
        protoLen = static_cast<int>(std::min<size_t>(sizeof(protoBuf) - 1, authProto.size()));
        std::memcpy(protoBuf, authProto.data(), static_cast<size_t>(protoLen));
        ckLen = static_cast<int>(std::min<size_t>(sizeof(ckBuf), authCookie.size()));
        std::memcpy(ckBuf, authCookie.data(), static_cast<size_t>(ckLen));
      }
      return x11PodOpenDisplay(&xfns, dispName.c_str(), protoBuf, protoLen, ckBuf, ckLen, ioPtr);
    };

    std::string targetDisp;
    std::string activeXauthPath;
    void* disp = nullptr;
    bool x11IoDisconnected = false;

    if (isGhost) {
      std::string xvfbBin = findBinaryInPath({"Xvfb"});
      if (xvfbBin.empty()) {
        sendStatus(sid, "unavailable", "Xvfb not installed on Linux endpoint (install xvfb for Ghost Graphical Sessions).");
        while (!stopReq && wsPtr && wsPtr->connected) {
          std::this_thread::sleep_for(std::chrono::milliseconds(300));
        }
        restoreX11Handlers();
        closeX11Libs();
        return;
      }

      int ghostW = (maxWidth.load() >= 1920) ? 1920 : 1280;
      int ghostH = (ghostW == 1920) ? 1080 : 720;

      // Reattach to existing persistent Ghost Xvfb display if still alive
      if (xvfbPid > 0 && ::kill(xvfbPid, 0) == 0 && !ghostDisplay.empty() && !ghostCookieVec.empty()) {
        targetDisp = ghostDisplay;
        activeXauthPath = ghostXauthPath;
        disp = openDisplayWithAuth(targetDisp, "MIT-MAGIC-COOKIE-1", ghostCookieVec, &x11IoDisconnected);
        if (disp) {
          pendingInitialGhostApp = false;
          std::string ghostDispJson = "[{\"index\":0,\"name\":\"Ghost Virtual Display\",\"width\":" +
              std::to_string(ghostW) + ",\"height\":" + std::to_string(ghostH) +
              ",\"left\":0,\"top\":0,\"primary\":true}]";
          sendStatus(sid, "active", "Reattached persistent Xvfb Ghost Display on " + targetDisp, targetDisp, ghostDispJson, 0, "[]");
        }
      }

      if (!disp) {
        cleanupGhostProcesses();
        for (int n = 90; n <= 99; ++n) {
          std::string sockPath = "/tmp/.X11-unix/X" + std::to_string(n);
          if (!fileExists(sockPath)) {
            targetDisp = ":" + std::to_string(n);
            break;
          }
        }
        if (targetDisp.empty()) targetDisp = ":99";
        ghostDisplay = targetDisp;
        std::string rtRoot = resolveSecureRuntimeRoot();
        if (rtRoot.empty()) {
          sendStatus(sid, "error", "Failed to locate secure runtime directory for Ghost Session");
          cleanupGhostProcesses();
          restoreX11Handlers();
          closeX11Libs();
          return;
        }
        std::string cleanSid = sanitizeId(sid, "s", 24);
        ghostXdgDir = rtRoot + "/xdg-" + cleanSid;
        ::mkdir(ghostXdgDir.c_str(), 0700);
        ::chmod(ghostXdgDir.c_str(), 0700);
        ghostXauthPath = rtRoot + "/xauth-" + cleanSid;
        activeXauthPath = ghostXauthPath;
        uint8_t ghostCookie[16]{};
        if (!writePrivateXauthFile(ghostXauthPath, targetDisp.substr(1), ghostCookie)) {
          sendStatus(sid, "error", "Failed to provision private Xauthority cookie for Ghost Session");
          cleanupGhostProcesses();
          restoreX11Handlers();
          closeX11Libs();
          return;
        }

        std::string xvfbCmd = xvfbBin + " " + targetDisp + " -screen 0 " + std::to_string(ghostW) + "x" + std::to_string(ghostH) +
            "x24 -nolisten tcp -auth \"" + ghostXauthPath + "\"";
        xvfbPid = spawnOnDisplay("", xvfbCmd);

        std::string dispSock = "/tmp/.X11-unix/X" + targetDisp.substr(1);
        ghostCookieVec.assign(ghostCookie, ghostCookie + 16);
        for (int tries = 0; tries < 30 && !stopReq; ++tries) {
          std::this_thread::sleep_for(std::chrono::milliseconds(100));
          if (!fileExists(dispSock)) continue;
          disp = openDisplayWithAuth(targetDisp, "MIT-MAGIC-COOKIE-1", ghostCookieVec, &x11IoDisconnected);
          if (disp) break;
        }
        if (!disp) {
          sendStatus(sid, "error", "Failed to start Xvfb Ghost X11 display on " + targetDisp);
          cleanupGhostProcesses();
          restoreX11Handlers();
          closeX11Libs();
          return;
        }

        // Start isolated session D-Bus daemon for GTK4/Qt/Chromium apps inside Ghost session
        std::string dbusDaemonBin = findBinaryInPath({"dbus-daemon"});
        if (!dbusDaemonBin.empty()) {
          std::string dbusSockPath = ghostXdgDir + "/bus";
          ::unlink(dbusSockPath.c_str());
          ghostDbusAddr = "unix:path=" + dbusSockPath;
          std::string dbusCmd = dbusDaemonBin + " --session --nopidfile --nofork --address=\"" + ghostDbusAddr + "\"";
          ghostDbusPid = spawnOnDisplay(targetDisp, dbusCmd);
          for (int wi = 0; wi < 10 && !fileExists(dbusSockPath); ++wi) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
          }
          if (!fileExists(dbusSockPath)) ghostDbusAddr.clear();
        }

        std::string wmBin = findBinaryInPath({"openbox", "fluxbox", "xfwm4", "metacity", "kwin_x11"});
        if (!wmBin.empty()) {
          std::string wmCmd = wmBin;
          if (wmBin.rfind("/openbox") != std::string::npos || wmBin == "openbox") {
            wmCmd += " --sm-disable";
          }
          if (ghostDbusAddr.empty()) {
            std::string drs = findBinaryInPath({"dbus-run-session"});
            if (!drs.empty()) wmCmd = drs + " -- " + wmCmd;
          }
          wmPid = spawnOnDisplay(targetDisp, wmCmd);
          // Wait briefly for EWMH WM to claim the display before mapping initial windows
          unsigned long wmChkAtom = x11PodInternAtom(&xfns, disp, "_NET_SUPPORTING_WM_CHECK", 0, &x11IoDisconnected);
          for (int wi = 0; wi < 16 && !stopReq && !x11IoDisconnected && wmChkAtom; ++wi) {
            unsigned long actualT = 0, nItems = 0;
            int actualF = 0;
            unsigned char* pData = nullptr;
            int rc = x11PodGetWindowProperty(&xfns, disp, xfns.root(disp, xfns.screen(disp)),
                                             wmChkAtom, 1, 0, &actualT, &actualF, &nItems, &pData, &x11IoDisconnected);
            if (pData && xfns.xfree) xfns.xfree(pData);
            if (rc == 0 && nItems > 0) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
          }
        }
        std::string ghostDispJson = "[{\"index\":0,\"name\":\"Ghost Virtual Display\",\"width\":" +
            std::to_string(ghostW) + ",\"height\":" + std::to_string(ghostH) +
            ",\"left\":0,\"top\":0,\"primary\":true}]";
        sendStatus(sid, "active", "Isolated Xvfb Ghost Display active on " + targetDisp, targetDisp, ghostDispJson, 0, "[]");
      }
    } else {
      std::string xauthPath;
      detectActiveLinuxX11(targetDisp, xauthPath);
      activeXauthPath = xauthPath;
      if (!targetDisp.empty()) {
        std::string authProto;
        std::vector<uint8_t> authCookie;
        if (!xauthPath.empty()) {
          readXauthCookieForDisplay(xauthPath, targetDisp, authProto, authCookie);
        }
        disp = openDisplayWithAuth(targetDisp, authProto, authCookie, &x11IoDisconnected);
      }
      if (!disp) {
        const char* wDisp = ::getenv("WAYLAND_DISPLAY");
        std::string reason = (wDisp && wDisp[0])
            ? "Endpoint desktop is using Wayland without XWayland/X11 access; Ghost Session (Xvfb) works independently."
            : "No active X11 graphical session detected (headless/locked console); Ghost Session or Background PTY works independently.";
        sendStatus(sid, "unavailable", reason);
        while (!stopReq && wsPtr && wsPtr->connected) {
          std::this_thread::sleep_for(std::chrono::milliseconds(350));
        }
        restoreX11Handlers();
        closeX11Libs();
        return;
      }
    }

    int scr = xfns.screen(disp);
    unsigned long rootWin = xfns.root(disp, scr);
    X11PodDisplayRect monRects[16]{};
    int monCount = 0;
    int rootW = 1280, rootH = 720;

    auto refreshX11Monitors = [&](int& outActiveIdx, std::string& outJson) {
      monCount = x11PodQueryDisplays(&xfns, disp, rootWin, monRects, 16, &rootW, &rootH, scr, &x11IoDisconnected);
      if (x11IoDisconnected) return;
      if (rootW <= 0) rootW = 1280;
      if (rootH <= 0) rootH = 720;
      if (monCount <= 0) {
        monRects[0] = X11PodDisplayRect{0, 0, rootW, rootH, 1, "Display 1"};
        monCount = 1;
      }
      std::sort(monRects, monRects + monCount, [](const X11PodDisplayRect& a, const X11PodDisplayRect& b) {
        if (a.primary != b.primary) return a.primary > b.primary;
        if (a.left != b.left) return a.left < b.left;
        return a.top < b.top;
      });
      int req = selectedMonitorIndex.load();
      outActiveIdx = (req >= 0 && req < monCount) ? req : 0;
      std::ostringstream oss;
      oss << "[";
      for (int i = 0; i < monCount; ++i) {
        if (i > 0) oss << ",";
        oss << "{\"index\":" << i
            << ",\"name\":\"" << jsonEscape(monRects[i].name)
            << "\",\"width\":" << monRects[i].width
            << ",\"height\":" << monRects[i].height
            << ",\"left\":" << monRects[i].left
            << ",\"top\":" << monRects[i].top
            << ",\"primary\":" << (monRects[i].primary ? "true" : "false") << "}";
      }
      oss << "]";
      outJson = oss.str();
    };

    int activeMonIdx = 0;
    std::string x11DispsJson;
    refreshX11Monitors(activeMonIdx, x11DispsJson);
    if (!isGhost && !x11IoDisconnected) {
      sendStatus(sid, "active", "Interactive Linux X11 Desktop Capture active (" + targetDisp + ")", "", x11DispsJson, activeMonIdx);
    }

    std::vector<uint8_t> downscaleBuf;
    std::vector<std::string> cmdsBuf;
    std::vector<InboundEv> evsBuf;
    std::string singleBuf;
    uint64_t lastX11Hash = 0;
    int64_t lastX11SentMs = 0;
    int lastSentMonIdx = activeMonIdx;
    PosixFfmpegH264Pipe x11H264Pipe;
    unsigned int shiftKc = (xfns.strKeysym && xfns.keycode) ? xfns.keycode(disp, xfns.strKeysym("Shift_L")) : 0;

    unsigned long atomNetClientList = isGhost ? x11PodInternAtom(&xfns, disp, "_NET_CLIENT_LIST", 0, &x11IoDisconnected) : 0;
    unsigned long atomNetActiveWindow = isGhost ? x11PodInternAtom(&xfns, disp, "_NET_ACTIVE_WINDOW", 0, &x11IoDisconnected) : 0;
    unsigned long atomNetWmName = isGhost ? x11PodInternAtom(&xfns, disp, "_NET_WM_NAME", 0, &x11IoDisconnected) : 0;
    unsigned long atomUtf8String = isGhost ? x11PodInternAtom(&xfns, disp, "UTF8_STRING", 0, &x11IoDisconnected) : 0;
    unsigned long atomWmName = isGhost ? x11PodInternAtom(&xfns, disp, "WM_NAME", 0, &x11IoDisconnected) : 0;
    unsigned long atomNetWmState = isGhost ? x11PodInternAtom(&xfns, disp, "_NET_WM_STATE", 0, &x11IoDisconnected) : 0;
    unsigned long atomNetWmStateHidden = isGhost ? x11PodInternAtom(&xfns, disp, "_NET_WM_STATE_HIDDEN", 0, &x11IoDisconnected) : 0;
    unsigned long atomNetWmPid = isGhost ? x11PodInternAtom(&xfns, disp, "_NET_WM_PID", 0, &x11IoDisconnected) : 0;
    unsigned long atomWmClass = isGhost ? x11PodInternAtom(&xfns, disp, "WM_CLASS", 0, &x11IoDisconnected) : 0;
    unsigned long atomWmState = isGhost ? x11PodInternAtom(&xfns, disp, "WM_STATE", 0, &x11IoDisconnected) : 0;
    unsigned long atomNetCloseWindow = isGhost ? x11PodInternAtom(&xfns, disp, "_NET_CLOSE_WINDOW", 0, &x11IoDisconnected) : 0;
    unsigned long atomWmProtocols = isGhost ? x11PodInternAtom(&xfns, disp, "WM_PROTOCOLS", 0, &x11IoDisconnected) : 0;
    unsigned long atomWmDeleteWindow = isGhost ? x11PodInternAtom(&xfns, disp, "WM_DELETE_WINDOW", 0, &x11IoDisconnected) : 0;

    auto readX11TextProp = [&](unsigned long w, unsigned long propAtom) -> std::string {
      if (!w || !propAtom || x11IoDisconnected) return "";
      unsigned long actualT = 0, nItems = 0;
      int actualF = 0;
      unsigned char* pData = nullptr;
      int rc = x11PodGetWindowProperty(&xfns, disp, w, propAtom, 256, 0 /* AnyPropertyType */,
                                       &actualT, &actualF, &nItems, &pData, &x11IoDisconnected);
      std::string res;
      if (rc == 0 && pData && nItems > 0 && actualF == 8) {
        size_t len = static_cast<size_t>(nItems);
        const char* cp = reinterpret_cast<const char*>(pData);
        size_t nul = 0;
        while (nul < len && cp[nul] != '\0') ++nul;
        res.assign(cp, nul);
      }
      if (pData && xfns.xfree) xfns.xfree(pData);
      return res;
    };

    auto readX11CardProp = [&](unsigned long w, unsigned long propAtom) -> unsigned long {
      if (!w || !propAtom || x11IoDisconnected) return 0;
      unsigned long actualT = 0, nItems = 0;
      int actualF = 0;
      unsigned char* pData = nullptr;
      int rc = x11PodGetWindowProperty(&xfns, disp, w, propAtom, 2, 0,
                                       &actualT, &actualF, &nItems, &pData, &x11IoDisconnected);
      unsigned long val = 0;
      if (rc == 0 && pData && nItems > 0 && actualF == 32) {
        val = *reinterpret_cast<unsigned long*>(pData);
      }
      if (pData && xfns.xfree) xfns.xfree(pData);
      return val;
    };

    auto parseWindowId = [](const std::string& raw) -> unsigned long {
      std::string s = trimStr(raw);
      if (s.empty()) return 0;
      char* endPtr = nullptr;
      errno = 0;
      unsigned long v = 0;
      if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        v = std::strtoul(s.c_str() + 2, &endPtr, 16);
      } else {
        v = std::strtoul(s.c_str(), &endPtr, 10);
      }
      if (errno == ERANGE || !endPtr || *endPtr != '\0') return 0;
      return v;
    };

    auto collectGhostWindows = [&](std::vector<unsigned long>& outIds) -> std::string {
      outIds.clear();
      if (x11IoDisconnected) return "[]";
      std::vector<unsigned long> wins;
      if (atomNetClientList) {
        unsigned long actualT = 0, nItems = 0;
        int actualF = 0;
        unsigned char* pData = nullptr;
        int rc = x11PodGetWindowProperty(&xfns, disp, rootWin, atomNetClientList, 256, 0,
                                         &actualT, &actualF, &nItems, &pData, &x11IoDisconnected);
        if (rc == 0 && pData && actualF == 32 && nItems > 0) {
          unsigned long* arr = reinterpret_cast<unsigned long*>(pData);
          for (unsigned long i = 0; i < nItems && wins.size() < 64; ++i) {
            if (arr[i] && arr[i] != rootWin) wins.push_back(arr[i]);
          }
        }
        if (pData && xfns.xfree) xfns.xfree(pData);
      }
      if (wins.empty() && !x11IoDisconnected) {
        unsigned long* children = nullptr;
        unsigned int nChild = 0;
        if (x11PodQueryTree(&xfns, disp, rootWin, &children, &nChild, &x11IoDisconnected) != 0 && children) {
          for (unsigned int i = 0; i < nChild && wins.size() < 64; ++i) {
            unsigned long cw = children[i];
            if (!cw || cw == rootWin) continue;
            VitrineXWindowAttributes wat{};
            if (x11PodGetWindowAttributes(&xfns, disp, cw, &wat, &x11IoDisconnected) != 0) {
              if (wat.override_redirect == 0 && (wat.map_state == 2 /* IsViewable */ || readX11CardProp(cw, atomWmState) == 3)) {
                std::string tCheck = readX11TextProp(cw, atomNetWmName);
                if (tCheck.empty()) tCheck = readX11TextProp(cw, atomWmName);
                if (!tCheck.empty()) wins.push_back(cw);
              }
            }
          }
          if (xfns.xfree) xfns.xfree(children);
        }
      }

      unsigned long activeWin = atomNetActiveWindow ? readX11CardProp(rootWin, atomNetActiveWindow) : 0;
      if (!activeWin && !x11IoDisconnected) {
        activeWin = x11PodGetInputFocus(&xfns, disp, &x11IoDisconnected);
      }

      std::string out = "[";
      bool first = true;
      for (unsigned long w : wins) {
        if (x11IoDisconnected) break;
        std::string title = readX11TextProp(w, atomNetWmName);
        if (title.empty()) title = readX11TextProp(w, atomWmName);
        std::string procName;
        unsigned long wPid = readX11CardProp(w, atomNetWmPid);
        if (wPid > 1) {
          procName = trimStr(readTextFile("/proc/" + std::to_string(wPid) + "/comm"));
        }
        if (procName.empty()) procName = readX11TextProp(w, atomWmClass);
        if (title.empty()) title = !procName.empty() ? procName : "Window";

        bool minimized = false;
        if (atomNetWmState && atomNetWmStateHidden) {
          unsigned long actualT = 0, nItems = 0;
          int actualF = 0;
          unsigned char* pData = nullptr;
          int rc = x11PodGetWindowProperty(&xfns, disp, w, atomNetWmState, 32, 0,
                                           &actualT, &actualF, &nItems, &pData, &x11IoDisconnected);
          if (rc == 0 && pData && actualF == 32 && nItems > 0) {
            unsigned long* states = reinterpret_cast<unsigned long*>(pData);
            for (unsigned long si = 0; si < nItems; ++si) {
              if (states[si] == atomNetWmStateHidden) { minimized = true; break; }
            }
          }
          if (pData && xfns.xfree) xfns.xfree(pData);
        }
        if (!minimized && atomWmState && readX11CardProp(w, atomWmState) == 3 /* IconicState */) {
          minimized = true;
        }
        bool isActive = (w == activeWin && !minimized);
        outIds.push_back(w);
        char idBuf[32]{};
        std::snprintf(idBuf, sizeof(idBuf), "0x%lx", w);
        if (!first) out += ",";
        first = false;
        out += "{\"id\":\"" + std::string(idBuf) +
               "\",\"title\":\"" + jsonEscape(title) +
               "\",\"processName\":\"" + jsonEscape(procName) +
               "\",\"active\":" + (isActive ? "true" : "false") +
               ",\"minimized\":" + (minimized ? "true" : "false") + "}";
      }
      out += "]";
      (void)atomUtf8String;
      return out;
    };

    std::vector<GhostWinAction> winActsBuf;
    std::vector<unsigned long> knownGhostWinIds;
    std::string lastGhostWinJson = "[]";
    int64_t lastGhostWinPollMs = 0;
    bool forceGhostWinRefresh = isGhost;

    std::vector<std::string> disabledXinputIds;
    std::vector<std::string> blankedOutputs;

    auto execX11ToolCapture = [&](const std::string& binPath, const std::vector<std::string>& args, std::string& outStdout) -> int {
      outStdout.clear();
      if (binPath.empty() || targetDisp.empty()) return -1;
      int pfd[2]{-1, -1};
      if (::pipe(pfd) != 0) return -1;
      setFdCloexec(pfd[0]);
      setFdCloexec(pfd[1]);
      std::map<std::string, std::string> envOverrides;
      envOverrides["DISPLAY"] = targetDisp;
      if (!activeXauthPath.empty()) envOverrides["XAUTHORITY"] = activeXauthPath;
      std::vector<std::string> envStorage;
      std::vector<char*> envPtrs;
      std::vector<std::string> unsetKeys;
      if (activeXauthPath.empty()) unsetKeys.push_back("XAUTHORITY");
      buildMergedEnv(envOverrides, envStorage, envPtrs, unsetKeys);

      std::vector<char*> argv;
      argv.push_back(const_cast<char*>(binPath.c_str()));
      for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
      argv.push_back(nullptr);

      pid_t cpid = ::fork();
      if (cpid == 0) {
        ::dup2(pfd[1], STDOUT_FILENO);
        int nullFd = ::open("/dev/null", O_RDWR);
        if (nullFd >= 0) {
          ::dup2(nullFd, STDIN_FILENO);
          ::dup2(nullFd, STDERR_FILENO);
        }
        closeAllFdsFrom(STDERR_FILENO + 1);
        ::execve(binPath.c_str(), argv.data(), envPtrs.data());
        ::_exit(127);
      }
      ::close(pfd[1]);
      if (cpid < 0) {
        ::close(pfd[0]);
        return -1;
      }
      char buf[4096];
      while (outStdout.size() < 65536) {
        ssize_t n = ::read(pfd[0], buf, sizeof(buf));
        if (n > 0) {
          outStdout.append(buf, static_cast<size_t>(n));
        } else if (n == 0 || errno != EINTR) {
          break;
        }
      }
      ::close(pfd[0]);
      int st = 0;
      while (::waitpid(cpid, &st, 0) < 0 && errno == EINTR) {}
      return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    };

    auto applyX11InputBlock = [&](bool enableBlock) {
      std::string xiBin = findBinaryInPath({"xinput"});
      if (xiBin.empty()) return;
      if (!enableBlock) {
        std::string dummy;
        for (const auto& id : disabledXinputIds) {
          execX11ToolCapture(xiBin, {"enable", id}, dummy);
        }
        disabledXinputIds.clear();
        return;
      }
      if (!disabledXinputIds.empty()) return;
      std::string listOut;
      if (execX11ToolCapture(xiBin, {"list", "--short"}, listOut) != 0) return;
      std::istringstream iss(listOut);
      std::string line;
      while (std::getline(iss, line)) {
        std::string low = toLowerAscii(line);
        if (low.find("virtual core") != std::string::npos || low.find("xtest") != std::string::npos) continue;
        if (low.find("slave  keyboard") == std::string::npos &&
            low.find("slave  pointer") == std::string::npos &&
            low.find("slave\tkeyboard") == std::string::npos &&
            low.find("slave\tpointer") == std::string::npos) continue;
        size_t pos = line.find("id=");
        if (pos == std::string::npos) continue;
        pos += 3;
        std::string idStr;
        while (pos < line.size() && line[pos] >= '0' && line[pos] <= '9') {
          idStr.push_back(line[pos++]);
        }
        if (idStr.empty()) continue;
        std::string dummy;
        if (execX11ToolCapture(xiBin, {"disable", idStr}, dummy) == 0) {
          disabledXinputIds.push_back(idStr);
        }
      }
    };

    auto applyX11ScreenBlank = [&](bool enableBlank) {
      std::string xrBin = findBinaryInPath({"xrandr"});
      if (xrBin.empty()) return;
      if (!enableBlank) {
        std::string dummy;
        for (const auto& outName : blankedOutputs) {
          execX11ToolCapture(xrBin, {"--output", outName, "--brightness", "1.0"}, dummy);
        }
        blankedOutputs.clear();
        return;
      }
      if (!blankedOutputs.empty()) return;
      std::string qOut;
      if (execX11ToolCapture(xrBin, {"--query"}, qOut) != 0) return;
      std::istringstream iss(qOut);
      std::string line;
      while (std::getline(iss, line)) {
        size_t cPos = line.find(" connected");
        if (cPos == std::string::npos || cPos == 0) continue;
        std::string outName = trimStr(line.substr(0, cPos));
        if (outName.empty() || outName.find(' ') != std::string::npos) continue;
        std::string dummy;
        if (execX11ToolCapture(xrBin, {"--output", outName, "--brightness", "0"}, dummy) == 0) {
          blankedOutputs.push_back(outName);
        }
      }
    };

    auto sendX11Keysym = [&](unsigned long ks, int action /* -1=tap, 0=up, 1=down */, bool forceShift) {
      if (ks == 0 || !xfns.keycode || !xfns.key || x11IoDisconnected) return;
      unsigned int kc = xfns.keycode(disp, ks);
      if (kc == 0) return;
      bool needShift = forceShift;
      if (!needShift && xfns.keycodeToKeysym) {
        unsigned long unshiftedKs = xfns.keycodeToKeysym(disp, kc, 0);
        if (unshiftedKs != ks && xfns.keycodeToKeysym(disp, kc, 1) == ks) {
          needShift = true;
        }
      }
      if (needShift && shiftKc != 0 && action != 0) {
        x11PodSendKeyCode(&xfns, disp, shiftKc, 1, &x11IoDisconnected);
      }
      if (!x11IoDisconnected) {
        if (action == -1) {
          x11PodSendKeyCode(&xfns, disp, kc, 1, &x11IoDisconnected);
          if (!x11IoDisconnected) x11PodSendKeyCode(&xfns, disp, kc, 0, &x11IoDisconnected);
        } else {
          x11PodSendKeyCode(&xfns, disp, kc, action, &x11IoDisconnected);
        }
      }
      if (needShift && shiftKc != 0 && action != 1 && !x11IoDisconnected) {
        x11PodSendKeyCode(&xfns, disp, shiftKc, 0, &x11IoDisconnected);
      }
    };

    auto lookupUtf8Keysym = [&](const std::string& utf8Ch) -> unsigned long {
      if (utf8Ch.empty() || !xfns.strKeysym) return 0;
      if (utf8Ch.size() == 1) {
        unsigned char c = static_cast<unsigned char>(utf8Ch[0]);
        if (c == '\n' || c == '\r') return xfns.strKeysym("Return");
        if (c == '\t') return xfns.strKeysym("Tab");
        bool ns = false;
        const char* nm = mapKeyToX11KeysymName(utf8Ch, &ns);
        if (nm) return xfns.strKeysym(nm);
        return xfns.strKeysym(utf8Ch.c_str());
      }
      // Decode single UTF-8 codepoint into X11 Unicode keysym (0x01000000 | codepoint)
      uint32_t cp = 0;
      const uint8_t b0 = static_cast<uint8_t>(utf8Ch[0]);
      if ((b0 & 0xE0) == 0xC0 && utf8Ch.size() >= 2) {
        cp = ((b0 & 0x1F) << 6) | (static_cast<uint8_t>(utf8Ch[1]) & 0x3F);
      } else if ((b0 & 0xF0) == 0xE0 && utf8Ch.size() >= 3) {
        cp = ((b0 & 0x0F) << 12) | ((static_cast<uint8_t>(utf8Ch[1]) & 0x3F) << 6) | (static_cast<uint8_t>(utf8Ch[2]) & 0x3F);
      } else if ((b0 & 0xF8) == 0xF0 && utf8Ch.size() >= 4) {
        cp = ((b0 & 0x07) << 18) | ((static_cast<uint8_t>(utf8Ch[1]) & 0x3F) << 12) |
             ((static_cast<uint8_t>(utf8Ch[2]) & 0x3F) << 6) | (static_cast<uint8_t>(utf8Ch[3]) & 0x3F);
      }
      return (cp > 0x7E) ? (0x01000000ul | static_cast<unsigned long>(cp)) : 0;
    };

    while (!stopReq && wsPtr && wsPtr->connected && !x11IoDisconnected) {
      auto t0 = std::chrono::steady_clock::now();

      if (!isGhost && privacyUpdateRequested.exchange(false)) {
        applyX11InputBlock(blockUserInput.load());
        applyX11ScreenBlank(blankUserScreen.load());
      }

      if (isGhost) {
        bool doDef = false;
        cmdsBuf.clear();
        winActsBuf.clear();
        {
          std::lock_guard<std::mutex> lk(queueMtx);
          doDef = pendingInitialGhostApp;
          pendingInitialGhostApp = false;
          cmdsBuf.swap(pendingLaunches);
          winActsBuf.swap(pendingWindowActions);
        }
        if (doDef) {
          launchGhostApp(targetDisp, "terminal");
          forceGhostWinRefresh = true;
        }
        for (const auto& c : cmdsBuf) {
          launchGhostApp(targetDisp, c);
          forceGhostWinRefresh = true;
        }
        if (!winActsBuf.empty()) {
          if (knownGhostWinIds.empty()) {
            lastGhostWinJson = collectGhostWindows(knownGhostWinIds);
          }
          for (const auto& act : winActsBuf) {
            unsigned long tw = parseWindowId(act.windowId);
            if (!tw) continue;
            bool isKnown = std::find(knownGhostWinIds.begin(), knownGhostWinIds.end(), tw) != knownGhostWinIds.end();
            if (!isKnown) {
              // Refresh once in case the window just opened
              lastGhostWinJson = collectGhostWindows(knownGhostWinIds);
              isKnown = std::find(knownGhostWinIds.begin(), knownGhostWinIds.end(), tw) != knownGhostWinIds.end();
            }
            if (!isKnown || x11IoDisconnected) continue;
            if (act.kind == "focus") {
              x11PodFocusWindow(&xfns, disp, rootWin, tw, atomNetActiveWindow, &x11IoDisconnected);
            } else if (act.kind == "close") {
              x11PodCloseWindow(&xfns, disp, rootWin, tw, atomNetCloseWindow, atomWmProtocols, atomWmDeleteWindow, &x11IoDisconnected);
            }
          }
          forceGhostWinRefresh = true;
        }
        int64_t nowWinMs = getMonotonicMs();
        if (forceGhostWinRefresh || (nowWinMs - lastGhostWinPollMs) >= 600) {
          forceGhostWinRefresh = false;
          lastGhostWinPollMs = nowWinMs;
          std::string curWinJson = collectGhostWindows(knownGhostWinIds);
          if (!x11IoDisconnected && curWinJson != lastGhostWinJson) {
            lastGhostWinJson = curWinJson;
            sendStatus(sid, "active", "Isolated Xvfb Ghost Display active on " + targetDisp, targetDisp, "", 0, lastGhostWinJson);
          }
        }
      }

      if (monitorSwitchRequested.exchange(false)) {
        refreshX11Monitors(activeMonIdx, x11DispsJson);
        if (!x11IoDisconnected && activeMonIdx != lastSentMonIdx) {
          lastSentMonIdx = activeMonIdx;
          sendStatus(sid, "active", "Interactive Linux X11 Desktop Capture active (" + targetDisp + ")", "", x11DispsJson, activeMonIdx);
        }
      } else {
        int reqM = selectedMonitorIndex.load();
        int desired = (reqM >= 0 && reqM < monCount) ? reqM : 0;
        if (desired != activeMonIdx) {
          activeMonIdx = desired;
          lastSentMonIdx = desired;
          sendStatus(sid, "active", "Interactive Linux X11 Desktop Capture active (" + targetDisp + ")", "", x11DispsJson, activeMonIdx);
        }
      }
      if (x11IoDisconnected) break;

      const X11PodDisplayRect& curMon = monRects[std::max(0, std::min(monCount - 1, activeMonIdx))];
      int srcX = std::max(0, curMon.left);
      int srcY = std::max(0, curMon.top);
      int srcW = (curMon.width > 0) ? curMon.width : rootW;
      int srcH = (curMon.height > 0) ? curMon.height : rootH;
      if (srcX + srcW > rootW) srcW = std::max(16, rootW - srcX);
      if (srcY + srcH > rootH) srcH = std::max(16, rootH - srcY);

      int curMaxW = maxWidth.load();
      int outW = (srcW > curMaxW) ? curMaxW : srcW;
      int outH = std::max(8, (srcH * outW) / std::max(1, srcW));
      outW = (outW + 7) & ~7;
      outH = (outH + 7) & ~7;

      evsBuf.clear();
      {
        std::lock_guard<std::mutex> lk(queueMtx);
        evsBuf.swap(inputEvents);
      }

      for (const auto& ev : evsBuf) {
        if (x11IoDisconnected) break;
        if (ev.kind == "clipboard" && !ev.text.empty()) {
          sendLinuxX11Clipboard(ev.text, targetDisp, activeXauthPath);
        } else if (ev.kind == "clipboard_pull") {
          std::string out = readLinuxX11Clipboard(targetDisp, activeXauthPath);
          if (wsPtr && wsPtr->connected && !sessionId.empty()) {
            wsPtr->sendText("{\"type\":\"media_clipboard_data\",\"sessionId\":\"" + jsonEscape(sessionId) +
                            "\",\"text\":\"" + jsonEscape(out) + "\"}");
          }
        } else if ((ev.kind == "mouse_move" || ev.kind == "mouse_down" || ev.kind == "mouse_up") && xfns.motion && xfns.button) {
          int cx = srcX + std::max(0, std::min(srcW - 1, (ev.x * srcW) / std::max(1, outW)));
          int cy = srcY + std::max(0, std::min(srcH - 1, (ev.y * srcH) / std::max(1, outH)));
          unsigned int btn = (ev.button == "right") ? 3u : (ev.button == "middle") ? 2u : 1u;
          int act = (ev.kind == "mouse_down") ? 1 : (ev.kind == "mouse_up") ? 0 : -1;
          x11PodSendMouse(&xfns, disp, cx, cy, (act >= 0 ? btn : 0u), act, &x11IoDisconnected);
        } else if (ev.kind == "mouse_wheel" && xfns.button) {
          unsigned int btn = (ev.deltaY < 0) ? 4u : 5u;
          x11PodSendMouse(&xfns, disp, -1, -1, btn, 2, &x11IoDisconnected);
        } else if ((ev.kind == "key_tap" || ev.kind == "key_down" || ev.kind == "key_up") && xfns.key && xfns.strKeysym && xfns.keycode) {
          bool needShift = false;
          const char* symName = mapKeyToX11KeysymName(ev.key, &needShift);
          if (!symName && ev.key.size() == 1) {
            singleBuf = ev.key;
            symName = singleBuf.c_str();
          }
          unsigned long ks = symName ? xfns.strKeysym(symName) : lookupUtf8Keysym(ev.key);
          if (ks != 0) {
            int kAct = (ev.kind == "key_tap") ? -1 : (ev.kind == "key_down" ? 1 : 0);
            sendX11Keysym(ks, kAct, needShift && !ev.shift);
          }
        } else if (ev.kind == "text_input" && !ev.text.empty() && xfns.key && xfns.strKeysym && xfns.keycode) {
          for (size_t ti = 0; ti < ev.text.size() && !x11IoDisconnected; ) {
            uint8_t b0 = static_cast<uint8_t>(ev.text[ti]);
            if (b0 == '\r' && ti + 1 < ev.text.size() && ev.text[ti + 1] == '\n') {
              sendX11Keysym(xfns.strKeysym("Return"), -1, false);
              ti += 2;
              continue;
            }
            size_t seqLen = 1;
            if ((b0 & 0xE0) == 0xC0) seqLen = 2;
            else if ((b0 & 0xF0) == 0xE0) seqLen = 3;
            else if ((b0 & 0xF8) == 0xF0) seqLen = 4;
            if (ti + seqLen > ev.text.size()) seqLen = 1;
            std::string chStr = ev.text.substr(ti, seqLen);
            ti += seqLen;
            bool ns = false;
            if (seqLen == 1) mapKeyToX11KeysymName(chStr, &ns);
            unsigned long ks = lookupUtf8Keysym(chStr);
            if (ks != 0) sendX11Keysym(ks, -1, ns);
          }
        } else if (ev.kind == "send_combo" && xfns.key && xfns.strKeysym && xfns.keycode) {
          std::vector<const char*> seq;
          if (ev.text == "ctrl_alt_del") seq = {"Control_L", "Alt_L", "Delete"};
          else if (ev.text == "win") seq = {"Super_L"};
          else if (ev.text == "alt_tab") seq = {"Alt_L", "Tab"};
          else if (ev.text == "alt_f4") seq = {"Alt_L", "F4"};
          else if (ev.text == "ctrl_shift_esc") seq = {"Control_L", "Shift_L", "Escape"};
          else if (ev.text == "printscreen") seq = {"Print"};
          else if (ev.text == "win_l") seq = {"Super_L", "l"};
          std::vector<unsigned int> kcs;
          for (const char* sn : seq) {
            unsigned long ks = xfns.strKeysym(sn);
            unsigned int kc = ks ? xfns.keycode(disp, ks) : 0;
            if (kc) kcs.push_back(kc);
          }
          for (unsigned int kc : kcs) {
            if (!x11IoDisconnected) x11PodSendKeyCode(&xfns, disp, kc, 1, &x11IoDisconnected);
          }
          for (auto it = kcs.rbegin(); it != kcs.rend(); ++it) {
            if (!x11IoDisconnected) x11PodSendKeyCode(&xfns, disp, *it, 0, &x11IoDisconnected);
          }
        }
      }
      if (!evsBuf.empty() && !x11IoDisconnected) x11PodFlush(&xfns, disp, &x11IoDisconnected);
      if (x11IoDisconnected) break;

      VitrineXImage* img = x11PodGetImage(&xfns, disp, rootWin, srcX, srcY, static_cast<unsigned int>(srcW), static_cast<unsigned int>(srcH), &x11IoDisconnected);
      if (img) {
        if (img->data && img->bits_per_pixel >= 24 && img->width > 0 && img->height > 0) {
          int bpp = img->bits_per_pixel / 8;
          if (img->bytes_per_line >= img->width * bpp) {
            int64_t nowMs = getMonotonicMs();
            const uint8_t* frameBgra = nullptr;
            int frameStride = 0;
            uint64_t fHash = 0;
            if (outW == img->width && outH == img->height && bpp == 4) {
              size_t totalBytes = static_cast<size_t>(outH) * static_cast<size_t>(img->bytes_per_line);
              fHash = computeFrameFnv1aSample(reinterpret_cast<const uint8_t*>(img->data), totalBytes);
              frameBgra = reinterpret_cast<const uint8_t*>(img->data);
              frameStride = img->bytes_per_line;
            } else {
              downscaleBuf.resize(static_cast<size_t>(outW) * static_cast<size_t>(outH) * 4u);
              const uint8_t* srcPtr = reinterpret_cast<const uint8_t*>(img->data);
              for (int y = 0; y < outH; ++y) {
                int sy = std::min(img->height - 1, (y * img->height) / outH);
                const uint8_t* srcRow = srcPtr + static_cast<size_t>(sy) * static_cast<size_t>(img->bytes_per_line);
                uint8_t* dstRow = downscaleBuf.data() + static_cast<size_t>(y) * static_cast<size_t>(outW) * 4u;
                for (int x = 0; x < outW; ++x) {
                  int sx = std::min(img->width - 1, (x * img->width) / outW);
                  const uint8_t* sp = srcRow + static_cast<size_t>(sx) * static_cast<size_t>(bpp);
                  dstRow[x * 4 + 0] = sp[0];
                  dstRow[x * 4 + 1] = sp[1];
                  dstRow[x * 4 + 2] = sp[2];
                  dstRow[x * 4 + 3] = 255;
                }
              }
              fHash = computeFrameFnv1aSample(downscaleBuf.data(), downscaleBuf.size());
              frameBgra = downscaleBuf.data();
              frameStride = outW * 4;
            }

            if (frameBgra) {
              if (!isGhost && showRemoteCursor.load() && xfns.xfixesGetCursorImage && xfns.xfree) {
                VitrineXFixesCursorImage* cur = x11PodGetCursorImage(&xfns, disp, &x11IoDisconnected);
                if (cur) {
                  if (cur->width > 0 && cur->height > 0 && cur->pixels != nullptr) {
                    int curScrX = static_cast<int>(cur->x) - static_cast<int>(cur->xhot);
                    int curScrY = static_cast<int>(cur->y) - static_cast<int>(cur->yhot);
                    if (cur->x >= srcX && cur->x < srcX + srcW && cur->y >= srcY && cur->y < srcY + srcH) {
                      if (frameBgra != downscaleBuf.data()) {
                        downscaleBuf.resize(static_cast<size_t>(outW) * static_cast<size_t>(outH) * 4u);
                        for (int ry = 0; ry < outH; ++ry) {
                          std::memcpy(
                              downscaleBuf.data() + static_cast<size_t>(ry) * static_cast<size_t>(outW) * 4u,
                              frameBgra + static_cast<size_t>(ry) * static_cast<size_t>(frameStride),
                              static_cast<size_t>(outW) * 4u);
                        }
                        frameBgra = downscaleBuf.data();
                        frameStride = outW * 4;
                        fHash = computeFrameFnv1aSample(downscaleBuf.data(), downscaleBuf.size());
                      }
                      int dstLeft = static_cast<int>(std::llround(
                          (static_cast<double>(curScrX - srcX) * static_cast<double>(outW)) / static_cast<double>(std::max(1, srcW))));
                      int dstTop = static_cast<int>(std::llround(
                          (static_cast<double>(curScrY - srcY) * static_cast<double>(outH)) / static_cast<double>(std::max(1, srcH))));
                      int scaledCw = std::max(1, static_cast<int>(std::llround(
                          (static_cast<double>(cur->width) * static_cast<double>(outW)) / static_cast<double>(std::max(1, srcW)))));
                      int scaledCh = std::max(1, static_cast<int>(std::llround(
                          (static_cast<double>(cur->height) * static_cast<double>(outH)) / static_cast<double>(std::max(1, srcH)))));
                      for (int dy = 0; dy < scaledCh; ++dy) {
                        int py = dstTop + dy;
                        if (py < 0 || py >= outH) continue;
                        int cy = (dy * cur->height) / scaledCh;
                        uint8_t* rowPtr = downscaleBuf.data() + static_cast<size_t>(py) * static_cast<size_t>(outW) * 4u;
                        for (int dx = 0; dx < scaledCw; ++dx) {
                          int px = dstLeft + dx;
                          if (px < 0 || px >= outW) continue;
                          int cx = (dx * cur->width) / scaledCw;
                          uint32_t cp = static_cast<uint32_t>(cur->pixels[static_cast<size_t>(cy) * cur->width + static_cast<size_t>(cx)]);
                          uint32_t a = (cp >> 24) & 0xFFu;
                          if (a == 0) continue;
                          uint32_t r = (cp >> 16) & 0xFFu;
                          uint32_t g = (cp >> 8) & 0xFFu;
                          uint32_t b = cp & 0xFFu;
                          uint32_t invA = 255u - a;
                          uint8_t* dstPx = rowPtr + static_cast<size_t>(px) * 4u;
                          dstPx[0] = static_cast<uint8_t>(std::min<uint32_t>(255u, b + (dstPx[0] * invA + 127u) / 255u));
                          dstPx[1] = static_cast<uint8_t>(std::min<uint32_t>(255u, g + (dstPx[1] * invA + 127u) / 255u));
                          dstPx[2] = static_cast<uint8_t>(std::min<uint32_t>(255u, r + (dstPx[2] * invA + 127u) / 255u));
                        }
                      }
                      fHash = computeFrameFnv1aSample(downscaleBuf.data(), downscaleBuf.size());
                    }
                  }
                  xfns.xfree(cur);
                }
              }

              int wantCodecId = activeCodecId.load();
              bool forceKey = forceH264Keyframe.exchange(false);
              bool sentVideo = false;
              if (wantCodecId >= 1 && wantCodecId <= 3) {
                if (x11H264Pipe.ensureStarted(outW, outH, targetFps.load(), forceKey,
                        [this, sid](uint8_t cid, const uint8_t* au, size_t auLen, int w, int h, bool isKey, bool isHw, uint32_t tsMs) {
                          sendVideoPkt(sid, cid, au, auLen, w, h, isKey, isHw, tsMs);
                        }, wantCodecId)) {
                  if (x11H264Pipe.writeBgraFrame(frameBgra, outW, outH, frameStride)) {
                    sentVideo = true;
                  } else {
                    x11H264Pipe.close();
                  }
                }
              } else {
                x11H264Pipe.close();
              }
              if (!sentVideo && (fHash != lastX11Hash || (nowMs - lastX11SentMs) >= 1000)) {
                sendEncodedFrame(sid, frameBgra, outW, outH, frameStride);
                lastX11Hash = fHash;
                lastX11SentMs = nowMs;
              }
            }
          }
        }
        if (img->f.destroy_image) {
          img->f.destroy_image(img);
        } else if (xfns.destroyImg) {
          xfns.destroyImg(img);
        }
      }

      auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
      int frameMs = 1000 / std::max(2, targetFps.load());
      int waitMs = (elapsedMs < frameMs) ? static_cast<int>(frameMs - elapsedMs) : 10;
      std::this_thread::sleep_for(std::chrono::milliseconds(waitMs));
    }

    if (!isGhost) {
      applyX11InputBlock(false);
      applyX11ScreenBlank(false);
    }
    x11H264Pipe.close();
    restoreX11Handlers();
    if (!x11IoDisconnected && disp) xfns.close(disp);
    closeX11Libs();
    cleanupGhostProcesses();
#endif
  }
};

}  // namespace vitrine_posix
