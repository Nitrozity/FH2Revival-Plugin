//-----------------------------------------------------------------------------
//  FH2Revival (Forza Horizon 2 Online Road Trip revival).  FH2 only: since v1.0.48 it contains no Halo code and does nothing
//  in any other title, so it can sit next to the Halo Sunrise plugin without the two touching the same game.
//  Originally built on Sunrise 2.0.
//
//  Dev:
//			Byrom
// 
//  Credits:
//			craftycodie - Sunrise (plugin hooks / base project)
//-----------------------------------------------------------------------------

#include "stdafx.h"
#include "CoreHooks.h"
#include "Utilities.h"

const char* SunriseVers = "1.0.50";   // FH2Revival version (was the Sunrise 2.x number)

HANDLE hXam;
BOOL bRunContinuous = TRUE;
BOOL bLoopHasComplete = FALSE;
BOOL bIsDevkit; // Set on plugin load. Skips doing xnotify on devkits
DWORD LastTitleId;

DWORD ForzaHorizon2 = 0x4D530AA4;


// -----------------------------------------------------------------------------
// FH2 v0.6.7 Road Trip completion-chain trace
//
// v0.6.6 narrowed the live Road Trip/request objects and exposed the generic
// completion chain in 0x82FEAF10: it calls request vfunc +0x3C, tests the
// boolean, then calls request vfunc +0x44. v0.6.7 instruments those two exact
// dynamic calls without changing their return values or retail state handling.
// The goal is to identify the precise ready/completion edge and snapshot what
// the +0x44 completion processor changes.
// -----------------------------------------------------------------------------
static volatile DWORD g_FH2RoadTripObject = 0;
static volatile DWORD g_FH2RoadTripRawObject = 0;
static volatile LONG  g_FH2RoadTripTapCalls = 0;
static BOOL g_FH2RoadTripTapInstalled = FALSE;
static volatile DWORD g_FH2NoteGen = 0;      // v1.0.79: bumped at every title start; the poll-thread notes start counting again
static volatile DWORD g_FH2PollPhase = 0, g_FH2PollLoops = 0;   // v1.0.79: where the poll thread is, written to the heartbeat file by its own thread

static DWORD g_FH2RoadTripLastObject = 0;
static DWORD g_FH2RoadTripLastWord280 = 0xFFFFFFFF;
static DWORD g_FH2RoadTripLastWord1EC = 0xFFFFFFFF;
static DWORD g_FH2RoadTripLastWord94 = 0xFFFFFFFF;
static BYTE  g_FH2RoadTripLast4D = 0xFF;
static DWORD g_FH2RoadTripTick = 0;
static LONG g_FH2RoadTripLastLoggedCalls = -1;

// Sticky hot-path observations. These are captured before 0x8283E4A0 consumes
// any transient flags, so a one-frame +0x281 pulse cannot be missed by the
// slower worker logger.
static volatile LONG g_FH2RoadTripSaw281 = 0;
static volatile LONG g_FH2RoadTripSaw282 = 0;
static volatile LONG g_FH2RoadTripSaw1EC = 0;
static volatile LONG g_FH2RoadTripSaw1ED = 0;
static volatile LONG g_FH2RoadTripFirst281Call = 0;
static volatile LONG g_FH2RoadTripFirst282Call = 0;
static volatile LONG g_FH2RoadTripFirst1ECCall = 0;
static volatile LONG g_FH2RoadTripFirst1EDCall = 0;
static LONG g_FH2RoadTripLastEventMaskLogged = -1;
static volatile LONG g_FH2RoadTripCompletionSpoofs = 0;
static volatile LONG g_FH2RoadTripFirstCompletionSpoofCall = 0;
static LONG g_FH2RoadTripLastCompletionSpoofsLogged = -1;


// v0.8.3 worker-thread Wireshark synchronization markers.
// Wireshark display filter: udp.port == 36099
static SOCKET g_FH2MarkerSocket = INVALID_SOCKET;
static DWORD g_FH2MarkerObject = 0;
static BOOL g_FH2MarkerSelectedSent = FALSE;
static BOOL g_FH2MarkerRequestSent = FALSE;
static BOOL g_FH2MarkerCompletionSent = FALSE;
static BOOL g_FH2MarkerConsumedSent = FALSE;
static LONG g_FH2MarkerSequence = 0;

static VOID FH2_ResetMarkerState(DWORD object)
{
    g_FH2MarkerObject = object;
    g_FH2MarkerSelectedSent = FALSE;
    g_FH2MarkerRequestSent = FALSE;
    g_FH2MarkerCompletionSent = FALSE;
    g_FH2MarkerConsumedSent = FALSE;
    // v0.8.3: also clear the sticky hot-event flags so a second Road Trip
    // object (backing out and re-entering) produces fresh markers.
    g_FH2RoadTripSaw281 = FALSE;
    g_FH2RoadTripSaw282 = FALSE;
    g_FH2RoadTripSaw1EC = FALSE;
    g_FH2RoadTripSaw1ED = FALSE;
}

static BOOL FH2_EnsureMarkerSocket()
{
    if (g_FH2MarkerSocket != INVALID_SOCKET)
        return TRUE;

    g_FH2MarkerSocket =
        NetDll_socket(XNCALLER_SYSAPP, AF_INET, SOCK_DGRAM, IPPROTO_UDP);

    if (g_FH2MarkerSocket == INVALID_SOCKET)
    {
        FH2_Log("PROVENANCE MARKER: socket creation failed wsa=%d",
            NetDll_WSAGetLastError());
        return FALSE;
    }

    FH2_Log("PROVENANCE MARKER: UDP socket=%d target=192.168.137.1:36099",
        (int)g_FH2MarkerSocket);
    return TRUE;
}

static VOID FH2_SendMarkerWorker(const CHAR* eventName, DWORD object,
    DWORD request, DWORD playlist, LONG tapCalls)
{
    if (!eventName)
        return;

    SOCKADDR_IN to;
    ZeroMemory(&to, sizeof(to));
    to.sin_family = AF_INET;

    // Xbox 360/PPC is big-endian; literals below are already network order.
    to.sin_addr.S_un.S_addr = 0xC0A88901; // 192.168.137.1
    to.sin_port = 0x8D03;                 // UDP 36099

    LONG seq = InterlockedIncrement(&g_FH2MarkerSequence);
    DWORD tick = GetTickCount();

    CHAR payload[192];
    sprintf_s(payload, sizeof(payload),
        "FH2RT|%s|seq=%d|tick=%u|calls=%d|obj=%08X|req=%08X|playlist=%u",
        eventName, seq, tick, tapCalls, object, request, playlist);

    // v0.8.3: UDP send disabled (never observed in Wireshark; secure-socket
    // drop suspected). Log-only markers.
    int result = 0;
    FH2_Log("PROVENANCE MARKER: event=%s seq=%d tick=%u calls=%d obj=0x%08X req=0x%08X playlist=%u sendResult=%d wsa=%d",
        eventName, seq, tick, tapCalls, object, request, playlist,
        result, (result == SOCKET_ERROR) ? NetDll_WSAGetLastError() : 0);
}

// Legacy v0.6.4 computed +0x282 writer capture state (not hooked by v0.6.6).
static volatile LONG g_FH2Computed282CaptureState = 0; // 0=armed, 1=ready/log later
static volatile LONG g_FH2Computed282HitCount = 0;
static DWORD g_FH2Computed282Object = 0;
static DWORD g_FH2Computed282RawReturn = 0;
static DWORD g_FH2Computed282Bool = 0;
static DWORD g_FH2Computed282State268 = 0;
static DWORD g_FH2Computed282Owner = 0;
static DWORD g_FH2Computed282Owner208 = 0;
static DWORD g_FH2Computed282Owner208Vtable = 0;
static DWORD g_FH2Computed282Vfunc38 = 0;
static DWORD g_FH2Computed282Request = 0;
static DWORD g_FH2Computed282TapCall = 0;
static BOOL  g_FH2Computed282Logged = FALSE;


// v0.6.0 exact-callsite dispatch capture. No file I/O occurs in the hook; the
// worker thread logs the captured snapshot later.
#define FH2_DISPATCH_SNAPSHOT_START 0x80
#define FH2_DISPATCH_SNAPSHOT_END   0x2A0
#define FH2_DISPATCH_SNAPSHOT_WORDS (((FH2_DISPATCH_SNAPSHOT_END - FH2_DISPATCH_SNAPSHOT_START) / 4) + 1)
static volatile LONG  g_FH2DispatchCaptureState = 0; // 0=armed, 1=capturing, 2=ready/logged later
static DWORD g_FH2DispatchCaptureObject = 0;
static DWORD g_FH2DispatchStateArg = 0;
static DWORD g_FH2DispatchReturn = 0;
static DWORD g_FH2DispatchBefore[FH2_DISPATCH_SNAPSHOT_WORDS];
static DWORD g_FH2DispatchAfter[FH2_DISPATCH_SNAPSHOT_WORDS];
static BOOL  g_FH2DispatchCaptureLogged = FALSE;

typedef DWORD (*FH2_DISPATCH_FN)(DWORD object, DWORD state);

static DWORD FH2_CaptureDispatchExact(DWORD object, DWORD state)
{
    BOOL capture = (InterlockedCompareExchange(&g_FH2DispatchCaptureState, 1, 0) == 0);
    if (capture)
    {
        g_FH2DispatchCaptureObject = object;
        g_FH2DispatchStateArg = state;
        DWORD i = 0;
        for (DWORD offset = FH2_DISPATCH_SNAPSHOT_START; offset <= FH2_DISPATCH_SNAPSHOT_END; offset += 4, ++i)
            g_FH2DispatchBefore[i] = *((volatile DWORD*)(object + offset));
    }

    FH2_DISPATCH_FN dispatch = (FH2_DISPATCH_FN)0x827FF930;
    DWORD result = dispatch(object, state);

    if (capture)
    {
        g_FH2DispatchReturn = result;
        DWORD i = 0;
        for (DWORD offset = FH2_DISPATCH_SNAPSHOT_START; offset <= FH2_DISPATCH_SNAPSHOT_END; offset += 4, ++i)
            g_FH2DispatchAfter[i] = *((volatile DWORD*)(object + offset));
        InterlockedExchange(&g_FH2DispatchCaptureState, 2);
    }
    return result;
}

__declspec(naked) VOID FH2_RoadTripExactDispatchCallHook()
{
    __asm
    {
        // v0.6.8 force-transition sweep. Retail reaches this call only after
        // the playlist request completes. Instead of dispatching state 0
        // (the path that produces Server N/A on current hardware), choose a
        // different already-valid dispatcher state based on the selected
        // playlist. This lets one compiled plugin test four transition
        // hypotheses:
        //   Amateur (2)    -> state 1
        //   Pro (3)        -> state 2
        //   Pure Skill (4) -> state 6
        //   Playground (5) -> state 7
        // Unknown playlist falls back to retail state 0.
        //
        // Replaces retail 0x8283E4D4..0x8283E4E0:
        //   li r4,0 ; mr r3,r31 ; bl 0x827FF930 ; li r11,0
        // PatchInJump(..., linked=TRUE) sets LR to 0x8283E4E4.
        mflr    r12
        stwu    r1, -0x70(r1)
        stw     r12, 0x68(r1)

        lbz     r11, 0x280(r31)
        cmpwi   cr6, r11, 2
        bne     cr6, force_check_pro
        li      r4, 1
        b       force_call

force_check_pro:
        cmpwi   cr6, r11, 3
        bne     cr6, force_check_pure
        li      r4, 2
        b       force_call

force_check_pure:
        cmpwi   cr6, r11, 4
        bne     cr6, force_check_playground
        li      r4, 6
        b       force_call

force_check_playground:
        cmpwi   cr6, r11, 5
        bne     cr6, force_retail
        li      r4, 7
        b       force_call

force_retail:
        li      r4, 0

force_call:
        mr      r3, r31
        bl      FH2_CaptureDispatchExact
        lwz     r12, 0x68(r1)
        addi    r1, r1, 0x70
        mtlr    r12
        li      r11, 0
        blr
    }
}

static VOID FH2_LogDispatchCaptureIfReady()
{
    if (g_FH2DispatchCaptureLogged || g_FH2DispatchCaptureState != 2)
        return;

    g_FH2DispatchCaptureLogged = TRUE;
    FH2_Log("ROADTRIP EXACT DISPATCH CAPTURE: obj=0x%08X stateArg=%u return=0x%08X",
        g_FH2DispatchCaptureObject, g_FH2DispatchStateArg, g_FH2DispatchReturn);

    DWORD changes = 0;
    for (DWORD i = 0; i < FH2_DISPATCH_SNAPSHOT_WORDS; ++i)
    {
        if (g_FH2DispatchBefore[i] == g_FH2DispatchAfter[i])
            continue;
        DWORD offset = FH2_DISPATCH_SNAPSHOT_START + (i * 4);
        FH2_Log("ROADTRIP DISPATCH DIFF: +0x%03X %08X -> %08X",
            offset, g_FH2DispatchBefore[i], g_FH2DispatchAfter[i]);
        ++changes;
    }
    FH2_Log("ROADTRIP DISPATCH DIFF SUMMARY: changes=%u", changes);
}

static VOID FH2_LogRuntimeDispatchCode()
{
    // 0x200 bytes is intentionally enough to cover the target and its immediate
    // helper body on the TU1 runtime image while keeping the startup log small.
    FH2_Log("ROADTRIP DISPATCH TARGET CODE: begin 0x827FF900..0x827FFB2C");
    for (DWORD a = 0x827FF900; a <= 0x827FFB2C; a += 4)
        FH2_Log("ROADTRIP DISPATCH TARGET CODE: 0x%08X = 0x%08X", a, *((DWORD*)a));
    FH2_Log("ROADTRIP DISPATCH TARGET CODE: end");
}



static BOOL FH2_IsLikelyReadablePointer(DWORD p);

// -----------------------------------------------------------------------------
// v0.7.7 Road Trip local-method runtime trace
//
// v0.7.6 proved the local E218/E298/E358/E428 methods have no direct BL callers,
// which is exactly what we expect for vtable-dispatched UI/state callbacks.
// v0.7.7 taps three safe points *after their prologues* so we can see which
// method fires when the player enters Road Trip and selects a playlist.
//
// No file I/O occurs in these hooks.  They only snapshot registers/fields;
// FH2_RoadTripStateTick() writes the log later.
// -----------------------------------------------------------------------------
struct FH2_LOCAL_METHOD_SNAPSHOT
{
    volatile LONG serial;
    volatile LONG hits;
    DWORD site;
    DWORD r3;
    DWORD r4;
    DWORD r5;
    DWORD r6;
    DWORD r7;
    DWORD r8;
    DWORD vtable;
    DWORD word94;
    DWORD word200;
    DWORD word204;
    DWORD word26C;
    DWORD word27C;
    DWORD word280;
    DWORD word284;
    BYTE byte1EC;
    BYTE byte1ED;
    BYTE byte281;
    BYTE byte282;
};

static FH2_LOCAL_METHOD_SNAPSHOT g_FH2LocalMethodSnaps[3];
static LONG g_FH2LocalMethodLoggedSerial[3] = { 0, 0, 0 };

static VOID FH2_RecordLocalMethodRuntime(DWORD site, DWORD r3, DWORD r4, DWORD r5, DWORD r6, DWORD r7, DWORD r8)
{
    int idx = -1;
    if (site == 0x8283E22C) idx = 0;       // body of vtable method 0x8283E218
    else if (site == 0x8283E2A8) idx = 1;  // body of vtable method 0x8283E298
    else if (site == 0x8283E36C) idx = 2;  // body of vtable method 0x8283E358
    if (idx < 0)
        return;

    FH2_LOCAL_METHOD_SNAPSHOT* s = &g_FH2LocalMethodSnaps[idx];
    s->site = site;
    s->r3 = r3;
    s->r4 = r4;
    s->r5 = r5;
    s->r6 = r6;
    s->r7 = r7;
    s->r8 = r8;

    if (FH2_IsLikelyReadablePointer(r3))
    {
        s->vtable = *((volatile DWORD*)(r3 + 0x00));
        s->word94 = *((volatile DWORD*)(r3 + 0x94));
        s->word200 = *((volatile DWORD*)(r3 + 0x200));
        s->word204 = *((volatile DWORD*)(r3 + 0x204));
        s->word26C = *((volatile DWORD*)(r3 + 0x26C));
        s->word27C = *((volatile DWORD*)(r3 + 0x27C));
        s->word280 = *((volatile DWORD*)(r3 + 0x280));
        s->word284 = *((volatile DWORD*)(r3 + 0x284));
        s->byte1EC = *((volatile BYTE*)(r3 + 0x1EC));
        s->byte1ED = *((volatile BYTE*)(r3 + 0x1ED));
        s->byte281 = *((volatile BYTE*)(r3 + 0x281));
        s->byte282 = *((volatile BYTE*)(r3 + 0x282));
    }
    else
    {
        s->vtable = 0;
        s->word94 = s->word200 = s->word204 = s->word26C = 0;
        s->word27C = s->word280 = s->word284 = 0;
        s->byte1EC = s->byte1ED = s->byte281 = s->byte282 = 0;
    }

    InterlockedIncrement(&s->hits);
    InterlockedIncrement(&s->serial);
}

static VOID FH2_LogLocalMethodRuntime()
{
    for (int i = 0; i < 3; ++i)
    {
        LONG serial = g_FH2LocalMethodSnaps[i].serial;
        if (serial == 0 || serial == g_FH2LocalMethodLoggedSerial[i])
            continue;

        g_FH2LocalMethodLoggedSerial[i] = serial;
        FH2_LOCAL_METHOD_SNAPSHOT* s = &g_FH2LocalMethodSnaps[i];

        FH2_Log("ROADTRIP LOCAL METHOD HIT: site=0x%08X hits=%d r3=0x%08X r4=0x%08X r5=0x%08X r6=0x%08X r7=0x%08X r8=0x%08X vt=0x%08X",
            s->site, s->hits, s->r3, s->r4, s->r5, s->r6, s->r7, s->r8, s->vtable);
        FH2_Log("ROADTRIP LOCAL METHOD STATE: site=0x%08X +94=0x%08X +200=0x%08X +204=0x%08X +26C=0x%08X +27C=0x%08X +280=0x%08X +284=0x%08X +1EC=%u +1ED=%u +281=%u +282=%u",
            s->site, s->word94, s->word200, s->word204, s->word26C,
            s->word27C, s->word280, s->word284,
            s->byte1EC, s->byte1ED, s->byte281, s->byte282);
    }
}

__declspec(naked) VOID FH2_LocalMethodHook_E22C()
{
    __asm
    {
        // Capture the original method arguments before retail mutates them.
        stwu    r1, -0xA0(r1)
        stw     r0,  0x20(r1)
        stw     r3,  0x24(r1)
        stw     r4,  0x28(r1)
        stw     r5,  0x2C(r1)
        stw     r6,  0x30(r1)
        stw     r7,  0x34(r1)
        stw     r8,  0x38(r1)
        stw     r9,  0x3C(r1)
        stw     r10, 0x40(r1)
        stw     r11, 0x44(r1)
        stw     r12, 0x48(r1)
        mflr    r0
        stw     r0,  0x4C(r1)
        mfctr   r0
        stw     r0,  0x50(r1)
        mfxer   r0
        stw     r0,  0x54(r1)

        lis     r3, 0x8283
        ori     r3, r3, 0xE22C
        lwz     r4, 0x24(r1)
        lwz     r5, 0x28(r1)
        lwz     r6, 0x2C(r1)
        lwz     r7, 0x30(r1)
        lwz     r8, 0x34(r1)
        lwz     r9, 0x38(r1)
        bl      FH2_RecordLocalMethodRuntime

        lwz     r0,  0x54(r1)
        mtxer   r0
        lwz     r0,  0x50(r1)
        mtctr   r0
        lwz     r0,  0x4C(r1)
        mtlr    r0
        lwz     r3,  0x24(r1)
        lwz     r4,  0x28(r1)
        lwz     r5,  0x2C(r1)
        lwz     r6,  0x30(r1)
        lwz     r7,  0x34(r1)
        lwz     r8,  0x38(r1)
        lwz     r9,  0x3C(r1)
        lwz     r10, 0x40(r1)
        lwz     r11, 0x44(r1)
        lwz     r12, 0x48(r1)
        lwz     r0,  0x20(r1)
        addi    r1, r1, 0xA0

        // Retail 0x8283E22C..0x8283E238.
        mr      r31, r3
        addi    r3, r11, -0x1C34
        lis     r12, 0x8300
        ori     r12, r12, 0x1ED0
        mtctr   r12
        bctrl
        mr      r4, r3

        lis     r12, 0x8283
        ori     r12, r12, 0xE23C
        mtctr   r12
        bctr
    }
}

__declspec(naked) VOID FH2_LocalMethodHook_E2A8()
{
    __asm
    {
        stwu    r1, -0xA0(r1)
        stw     r0,  0x20(r1)
        stw     r3,  0x24(r1)
        stw     r4,  0x28(r1)
        stw     r5,  0x2C(r1)
        stw     r6,  0x30(r1)
        stw     r7,  0x34(r1)
        stw     r8,  0x38(r1)
        stw     r9,  0x3C(r1)
        stw     r10, 0x40(r1)
        stw     r11, 0x44(r1)
        stw     r12, 0x48(r1)
        mflr    r0
        stw     r0,  0x4C(r1)
        mfctr   r0
        stw     r0,  0x50(r1)
        mfxer   r0
        stw     r0,  0x54(r1)

        lis     r3, 0x8283
        ori     r3, r3, 0xE2A8
        lwz     r4, 0x24(r1)
        lwz     r5, 0x28(r1)
        lwz     r6, 0x2C(r1)
        lwz     r7, 0x30(r1)
        lwz     r8, 0x34(r1)
        lwz     r9, 0x38(r1)
        bl      FH2_RecordLocalMethodRuntime

        lwz     r0,  0x54(r1)
        mtxer   r0
        lwz     r0,  0x50(r1)
        mtctr   r0
        lwz     r0,  0x4C(r1)
        mtlr    r0
        lwz     r3,  0x24(r1)
        lwz     r4,  0x28(r1)
        lwz     r5,  0x2C(r1)
        lwz     r6,  0x30(r1)
        lwz     r7,  0x34(r1)
        lwz     r8,  0x38(r1)
        lwz     r9,  0x3C(r1)
        lwz     r10, 0x40(r1)
        lwz     r11, 0x44(r1)
        lwz     r12, 0x48(r1)
        lwz     r0,  0x20(r1)
        addi    r1, r1, 0xA0

        // Retail 0x8283E2A8..0x8283E2B4.
        mr      r31, r3
        mr      r28, r5
        mr      r27, r6
        lwz     r11, 0xA194(r11)

        lis     r12, 0x8283
        ori     r12, r12, 0xE2B8
        mtctr   r12
        bctr
    }
}

__declspec(naked) VOID FH2_LocalMethodHook_E36C()
{
    __asm
    {
        stwu    r1, -0xA0(r1)
        stw     r0,  0x20(r1)
        stw     r3,  0x24(r1)
        stw     r4,  0x28(r1)
        stw     r5,  0x2C(r1)
        stw     r6,  0x30(r1)
        stw     r7,  0x34(r1)
        stw     r8,  0x38(r1)
        stw     r9,  0x3C(r1)
        stw     r10, 0x40(r1)
        stw     r11, 0x44(r1)
        stw     r12, 0x48(r1)
        mflr    r0
        stw     r0,  0x4C(r1)
        mfctr   r0
        stw     r0,  0x50(r1)
        mfxer   r0
        stw     r0,  0x54(r1)

        lis     r3, 0x8283
        ori     r3, r3, 0xE36C
        lwz     r4, 0x24(r1)
        lwz     r5, 0x28(r1)
        lwz     r6, 0x2C(r1)
        lwz     r7, 0x30(r1)
        lwz     r8, 0x34(r1)
        lwz     r9, 0x38(r1)
        bl      FH2_RecordLocalMethodRuntime

        lwz     r0,  0x54(r1)
        mtxer   r0
        lwz     r0,  0x50(r1)
        mtctr   r0
        lwz     r0,  0x4C(r1)
        mtlr    r0
        lwz     r3,  0x24(r1)
        lwz     r4,  0x28(r1)
        lwz     r5,  0x2C(r1)
        lwz     r6,  0x30(r1)
        lwz     r7,  0x34(r1)
        lwz     r8,  0x38(r1)
        lwz     r9,  0x3C(r1)
        lwz     r10, 0x40(r1)
        lwz     r11, 0x44(r1)
        lwz     r12, 0x48(r1)
        lwz     r0,  0x20(r1)
        addi    r1, r1, 0xA0

        // Retail 0x8283E36C..0x8283E378.
        mr      r31, r3
        addi    r3, r3, 0x204
        mr      r30, r4
        lis     r12, 0x826C
        ori     r12, r12, 0xED10
        mtctr   r12
        bctrl

        lis     r12, 0x8283
        ori     r12, r12, 0xE37C
        mtctr   r12
        bctr
    }
}


// -----------------------------------------------------------------------------
// v0.7.8 exact playlist-selection callback trace
//
// 0x82838CE0 is the exact TU09 instruction that writes the chosen playlist byte:
//     stb r4,0x280(r31)
// It is shared by Road Trip vtable methods 0x82838C80 / 0x82838C28.
// Immediately after the store, retail calls 0x826D63C0 with r3 = obj+0x204.
//
// Unlike the earlier E218/E298 hooks, this site does not depend on an incoming
// r11 value across PatchInJump, so it is safe to trampoline.
//
// We capture only selection values 2..5 and preserve all retail behavior.
// -----------------------------------------------------------------------------
struct FH2_SELECTION_SNAPSHOT
{
    volatile LONG serial;
    volatile LONG hits;
    DWORD object;
    DWORD vtable;
    DWORD selected;
    DWORD requestBefore;
    DWORD requestAfterHelper;
    DWORD word200;
    DWORD word204;
    DWORD word26C;
    DWORD word27C;
    DWORD word284;
    DWORD savedOuterReturn;
    DWORD currentLR;
    BYTE byte1EC;
    BYTE byte1ED;
    BYTE byte281;
    BYTE byte282;
};

static FH2_SELECTION_SNAPSHOT g_FH2SelectionSnapshot;
static LONG g_FH2SelectionLoggedSerial = 0;

static VOID FH2_RecordSelectionCallbackFast(DWORD object, DWORD selected, DWORD savedOuterReturn, DWORD currentLR)
{
    BYTE playlist = (BYTE)(selected & 0xFF);
    if (playlist < 2 || playlist > 5)
        return;

    if (!FH2_IsLikelyReadablePointer(object))
        return;

    DWORD vt = *((volatile DWORD*)(object + 0x00));
    if (vt != 0x820728D4)
        return;

    FH2_SELECTION_SNAPSHOT* s = &g_FH2SelectionSnapshot;
    s->object = object;
    s->vtable = vt;
    s->selected = playlist;
    s->requestBefore = *((volatile DWORD*)(object + 0x94));
    s->requestAfterHelper = 0xFFFFFFFF;
    s->word200 = *((volatile DWORD*)(object + 0x200));
    s->word204 = *((volatile DWORD*)(object + 0x204));
    s->word26C = *((volatile DWORD*)(object + 0x26C));
    s->word27C = *((volatile DWORD*)(object + 0x27C));
    s->word284 = *((volatile DWORD*)(object + 0x284));
    s->savedOuterReturn = savedOuterReturn;
    s->currentLR = currentLR;
    s->byte1EC = *((volatile BYTE*)(object + 0x1EC));
    s->byte1ED = *((volatile BYTE*)(object + 0x1ED));
    s->byte281 = *((volatile BYTE*)(object + 0x281));
    s->byte282 = *((volatile BYTE*)(object + 0x282));

    InterlockedIncrement(&s->hits);
    InterlockedIncrement(&s->serial);
}

static VOID FH2_RecordSelectionAfterHelperFast(DWORD object)
{
    if (!FH2_IsLikelyReadablePointer(object))
        return;

    if (*((volatile DWORD*)object) != 0x820728D4)
        return;

    g_FH2SelectionSnapshot.requestAfterHelper =
        *((volatile DWORD*)(object + 0x94));
}

static VOID FH2_LogSelectionCallbackIfReady()
{
    LONG serial = g_FH2SelectionSnapshot.serial;
    if (serial == 0 || serial == g_FH2SelectionLoggedSerial)
        return;

    g_FH2SelectionLoggedSerial = serial;
    FH2_SELECTION_SNAPSHOT* s = &g_FH2SelectionSnapshot;

    FH2_Log("ROADTRIP SELECTION CALLBACK HIT: hits=%d obj=0x%08X vt=0x%08X selected=%u requestBefore=0x%08X requestAfterHelper=0x%08X",
        s->hits, s->object, s->vtable, s->selected, s->requestBefore, s->requestAfterHelper);
    FH2_Log("ROADTRIP SELECTION CALLBACK STATE: +200=0x%08X +204=0x%08X +26C=0x%08X +27C=0x%08X +284=0x%08X +1EC=%u +1ED=%u +281=%u +282=%u",
        s->word200, s->word204, s->word26C, s->word27C, s->word284,
        s->byte1EC, s->byte1ED, s->byte281, s->byte282);
    FH2_Log("ROADTRIP SELECTION CALLBACK RETURN: savedOuter=0x%08X currentLR=0x%08X",
        s->savedOuterReturn, s->currentLR);

    // The current LR at this hook is expected to be the return from the vfunc
    // call immediately before the playlist store. The function's saved outer
    // LR is more useful: it identifies the indirect vtable callsite that invoked
    // the playlist callback. Dump a focused window around that return address.
    DWORD ret = s->savedOuterReturn;
    if (ret >= 0x82000040 && ret < 0x84000000)
    {
        DWORD begin = ret - 0x40;
        DWORD end = ret + 0x60;
        FH2_Log("ROADTRIP SELECTION CALLER CODE: begin 0x%08X..0x%08X return=0x%08X", begin, end, ret);
        for (DWORD a = begin; a <= end; a += 4)
            FH2_Log("ROADTRIP SELECTION CALLER CODE: %c 0x%08X = 0x%08X",
                (a == ret ? '>' : ' '), a, *((volatile DWORD*)a));
        FH2_Log("ROADTRIP SELECTION CALLER CODE: end");
    }
    else
    {
        FH2_Log("ROADTRIP SELECTION CALLER CODE: saved outer return 0x%08X outside expected XEX range.", ret);
    }
}

__declspec(naked) VOID FH2_SelectionCallbackHook_CE0()
{
    __asm
    {
        // Preserve volatile state while recording the exact playlist write.
        stwu    r1, -0xA0(r1)
        stw     r0,  0x20(r1)
        stw     r3,  0x24(r1)
        stw     r4,  0x28(r1)
        stw     r5,  0x2C(r1)
        stw     r6,  0x30(r1)
        stw     r7,  0x34(r1)
        stw     r8,  0x38(r1)
        stw     r9,  0x3C(r1)
        stw     r10, 0x40(r1)
        stw     r11, 0x44(r1)
        stw     r12, 0x48(r1)
        mflr    r0
        stw     r0,  0x4C(r1)
        mfctr   r0
        stw     r0,  0x50(r1)
        mfxer   r0
        stw     r0,  0x54(r1)

        // Arguments:
        // r3 = Road Trip object (r31)
        // r4 = selected playlist byte
        // r5 = saved outer LR from the retail frame. The current retail frame
        //      is 0x70 bytes; after our -0xA0 frame, saved LR is at +0x108.
        // r6 = current LR (normally 0x82838CD8 after the preceding bctrl).
        mr      r3, r31
        lwz     r4, 0x28(r1)
        lwz     r5, 0x108(r1)
        lwz     r6, 0x4C(r1)
        bl      FH2_RecordSelectionCallbackFast

        lwz     r0,  0x54(r1)
        mtxer   r0
        lwz     r0,  0x50(r1)
        mtctr   r0
        lwz     r0,  0x4C(r1)
        mtlr    r0
        lwz     r3,  0x24(r1)
        lwz     r4,  0x28(r1)
        lwz     r5,  0x2C(r1)
        lwz     r6,  0x30(r1)
        lwz     r7,  0x34(r1)
        lwz     r8,  0x38(r1)
        lwz     r9,  0x3C(r1)
        lwz     r10, 0x40(r1)
        lwz     r11, 0x44(r1)
        lwz     r12, 0x48(r1)
        lwz     r0,  0x20(r1)
        addi    r1, r1, 0xA0

        // Replay retail 0x82838CE0..0x82838CEC exactly.
        stb     r4, 0x280(r31)

        lis     r12, 0x826D
        ori     r12, r12, 0x63C0
        mtctr   r12
        bctrl

        // Exact request-birth checkpoint: did the helper itself populate
        // RoadTrip+0x94?  This runs synchronously before the retail global
        // selection store at 0x82838CF0.
        mr      r3, r31
        bl      FH2_RecordSelectionAfterHelperFast

        lbz     r11, 0x280(r31)
        lis     r10, 0x8338

        // Resume at retail 0x82838CF0 (stw r11,0x7758(r10)).
        lis     r12, 0x8284
        addi    r12, r12, -0x7310
        mtctr   r12
        bctr
    }
}

static const char* FH2_DFormOpName(DWORD opcode)
{
    switch (opcode)
    {
    case 32: return "lwz";
    case 33: return "lwzu";
    case 34: return "lbz";
    case 35: return "lbzu";
    case 36: return "stw";
    case 37: return "stwu";
    case 38: return "stb";
    case 39: return "stbu";
    case 40: return "lhz";
    case 41: return "lhzu";
    case 42: return "lha";
    case 43: return "lhau";
    case 44: return "sth";
    case 45: return "sthu";
    default: return "dform";
    }
}

static VOID FH2_ScanSelectionGlobalRefs(PLDR_DATA_TABLE_ENTRY module)
{
    if (!module || !module->ImageBase || module->SizeOfNtImage < 0x40)
        return;

    DWORD start = (DWORD)module->ImageBase;
    DWORD end = start + module->SizeOfNtImage;
    DWORD matches = 0;

    FH2_Log("ROADTRIP SELECTION GLOBAL SCAN: target=0x83387758 begin");

    // TU09's confirmed writer uses:
    //   lis r10,0x8338
    //   ...
    //   stw r11,0x7758(r10)
    //
    // Find every analogous reference where the same base register was loaded
    // with lis ...,0x8338 within the preceding 8 instructions.
    for (DWORD a = start + 0x20; a + 4 <= end; a += 4)
    {
        DWORD insn = *((volatile DWORD*)a);
        DWORD opcode = insn >> 26;
        if (!(opcode == 32 || opcode == 33 || opcode == 34 || opcode == 35 ||
              opcode == 36 || opcode == 37 || opcode == 38 || opcode == 39 ||
              opcode == 40 || opcode == 41 || opcode == 42 || opcode == 43 ||
              opcode == 44 || opcode == 45))
            continue;

        if ((WORD)(insn & 0xFFFF) != 0x7758)
            continue;

        DWORD ra = (insn >> 16) & 0x1F;
        if (ra == 0)
            continue;

        BOOL baseConfirmed = FALSE;
        DWORD lisAt = 0;
        for (DWORD back = 4; back <= 0x20; back += 4)
        {
            DWORD p = a - back;
            DWORD prev = *((volatile DWORD*)p);
            DWORD prevOp = prev >> 26;
            DWORD rt = (prev >> 21) & 0x1F;
            DWORD prevRa = (prev >> 16) & 0x1F;
            WORD imm = (WORD)(prev & 0xFFFF);

            // lis rN,imm == addis rN,r0,imm
            if (prevOp == 15 && rt == ra && prevRa == 0)
            {
                if (imm == 0x8338)
                {
                    baseConfirmed = TRUE;
                    lisAt = p;
                }
                break;
            }
        }

        if (!baseConfirmed)
            continue;

        ++matches;
        DWORD rt = (insn >> 21) & 0x1F;
        FH2_Log("ROADTRIP SELECTION GLOBAL REF: at=0x%08X op=%s r%u,0x7758(r%u) lisAt=0x%08X insn=%08X",
            a, FH2_DFormOpName(opcode), rt, ra, lisAt, insn);

        DWORD winStart = (a >= start + 0x50) ? a - 0x50 : start;
        DWORD winEnd = a + 0x70;
        if (winEnd + 4 > end)
            winEnd = end - 4;

        FH2_Log("ROADTRIP SELECTION GLOBAL REF CODE: begin 0x%08X..0x%08X ref=0x%08X",
            winStart, winEnd, a);
        for (DWORD p = winStart; p <= winEnd; p += 4)
            FH2_Log("ROADTRIP SELECTION GLOBAL REF CODE: %c 0x%08X = 0x%08X",
                (p == a ? '>' : ' '), p, *((volatile DWORD*)p));
        FH2_Log("ROADTRIP SELECTION GLOBAL REF CODE: end");
    }

    FH2_Log("ROADTRIP SELECTION GLOBAL SCAN: target=0x83387758 matches=%u end", matches);
}

static VOID FH2_DumpSelectionHelperCode()
{
    FH2_Log("ROADTRIP SELECTION HELPER CODE: begin 0x826D6380..0x826D6500");
    for (DWORD a = 0x826D6380; a <= 0x826D6500; a += 4)
        FH2_Log("ROADTRIP SELECTION HELPER CODE: 0x%08X = 0x%08X", a, *((volatile DWORD*)a));
    FH2_Log("ROADTRIP SELECTION HELPER CODE: end");
}

// -----------------------------------------------------------------------------
// v0.6.1 completion-producer tracing
// -----------------------------------------------------------------------------
#define FH2_PRODUCER_REQ_WORDS 32
#define FH2_PRODUCER_VT_WORDS  32

static volatile LONG g_FH2ProducerCaptureState = 0; // 0=armed, 1=capturing, 2=ready
static DWORD g_FH2ProducerSite = 0;
static DWORD g_FH2ProducerObject = 0;
static DWORD g_FH2ProducerValue = 0;
static DWORD g_FH2ProducerAux1 = 0;
static DWORD g_FH2ProducerAux2 = 0;
static BYTE  g_FH2ProducerPre281 = 0;
static BYTE  g_FH2ProducerPre282 = 0;
static BYTE  g_FH2ProducerPre1EC = 0;
static BYTE  g_FH2ProducerPre1ED = 0;
static DWORD g_FH2ProducerPlaylistWord = 0;
static DWORD g_FH2ProducerRequest = 0;
static DWORD g_FH2ProducerRequestVtable = 0;
static DWORD g_FH2ProducerRequestWords[FH2_PRODUCER_REQ_WORDS];
static DWORD g_FH2ProducerVtableWords[FH2_PRODUCER_VT_WORDS];
static BOOL  g_FH2ProducerCaptureLogged = FALSE;

static BOOL FH2_IsLikelyReadablePointer(DWORD p)
{
    // v0.8.31: the old version only range-checked the address. The 500 ms worker reads fields up to +0x290 of the
    // Road Trip object; once the game freed that object (lobby created / Online Road Trip exited) the read hit an
    // unmapped page -> access violation in OUR thread -> DashLaunch "Fatal Crash Intercepted". Check real mapping
    // for the whole 0x300-byte span.
    if (p & 3)
        return FALSE;
    if (!((p >= 0x20000000 && p < 0x50000000) || (p >= 0x80000000 && p < 0x90000000)))
        return FALSE;
    for (DWORD o = 0; o < 0x300; o += 0x1000)
        if (!MmIsAddressValid((PVOID)(p + o))) return FALSE;
    return MmIsAddressValid((PVOID)(p + 0x2FF)) ? TRUE : FALSE;
}

static VOID FH2_RecordCompletionProducer(DWORD object, DWORD value, DWORD site, DWORD aux1, DWORD aux2)
{
    if (!object || object != g_FH2RoadTripObject)
        return;

    DWORD playlistWord = *((volatile DWORD*)(object + 0x280));
    BYTE playlist = *((volatile BYTE*)(object + 0x280));
    DWORD request = *((volatile DWORD*)(object + 0x94));

    // Only arm on an actual active playlist request. This prevents screen-entry
    // initialization/reset stores from stealing the one-shot capture.
    if (playlist < 2 || playlist > 5 || !FH2_IsLikelyReadablePointer(request))
        return;

    if (InterlockedCompareExchange(&g_FH2ProducerCaptureState, 1, 0) != 0)
        return;

    g_FH2ProducerSite = site;
    g_FH2ProducerObject = object;
    g_FH2ProducerValue = value;
    g_FH2ProducerAux1 = aux1;
    g_FH2ProducerAux2 = aux2;
    g_FH2ProducerPre281 = *((volatile BYTE*)(object + 0x281));
    g_FH2ProducerPre282 = *((volatile BYTE*)(object + 0x282));
    g_FH2ProducerPre1EC = *((volatile BYTE*)(object + 0x1EC));
    g_FH2ProducerPre1ED = *((volatile BYTE*)(object + 0x1ED));
    g_FH2ProducerPlaylistWord = playlistWord;
    g_FH2ProducerRequest = request;

    DWORD i;
    for (i = 0; i < FH2_PRODUCER_REQ_WORDS; ++i)
        g_FH2ProducerRequestWords[i] = *((volatile DWORD*)(request + (i * 4)));

    DWORD vt = g_FH2ProducerRequestWords[0];
    g_FH2ProducerRequestVtable = vt;
    if (FH2_IsLikelyReadablePointer(vt))
    {
        for (i = 0; i < FH2_PRODUCER_VT_WORDS; ++i)
            g_FH2ProducerVtableWords[i] = *((volatile DWORD*)(vt + (i * 4)));
    }
    else
    {
        for (i = 0; i < FH2_PRODUCER_VT_WORDS; ++i)
            g_FH2ProducerVtableWords[i] = 0;
    }

    InterlockedExchange(&g_FH2ProducerCaptureState, 2);
}

static VOID FH2_LogCompletionProducerIfReady()
{
    if (g_FH2ProducerCaptureLogged || g_FH2ProducerCaptureState != 2)
        return;

    g_FH2ProducerCaptureLogged = TRUE;
    FH2_Log("ROADTRIP PRODUCER HIT: site=0x%08X obj=0x%08X value=0x%08X aux1=0x%08X aux2=0x%08X",
        g_FH2ProducerSite, g_FH2ProducerObject, g_FH2ProducerValue, g_FH2ProducerAux1, g_FH2ProducerAux2);
    FH2_Log("ROADTRIP PRODUCER PRESTATE: +281=%u +282=%u +1EC=%u +1ED=%u +280word=%08X +94=request=0x%08X reqVT=0x%08X",
        g_FH2ProducerPre281, g_FH2ProducerPre282, g_FH2ProducerPre1EC, g_FH2ProducerPre1ED,
        g_FH2ProducerPlaylistWord, g_FH2ProducerRequest, g_FH2ProducerRequestVtable);

    DWORD start = g_FH2ProducerSite - 0x60;
    DWORD end = g_FH2ProducerSite + 0x80;
    FH2_Log("ROADTRIP PRODUCER CODE: begin 0x%08X..0x%08X around site 0x%08X", start, end, g_FH2ProducerSite);
    for (DWORD a = start; a <= end; a += 4)
        FH2_Log("ROADTRIP PRODUCER CODE: %s0x%08X = 0x%08X", (a == g_FH2ProducerSite) ? "> " : "  ", a, *((DWORD*)a));
    FH2_Log("ROADTRIP PRODUCER CODE: end");

    FH2_Log("ROADTRIP REQUEST SNAPSHOT: ptr=0x%08X", g_FH2ProducerRequest);
    for (DWORD i = 0; i < FH2_PRODUCER_REQ_WORDS; i += 4)
    {
        FH2_Log("ROADTRIP REQUEST +0x%02X: %08X %08X %08X %08X",
            i * 4,
            g_FH2ProducerRequestWords[i + 0],
            g_FH2ProducerRequestWords[i + 1],
            g_FH2ProducerRequestWords[i + 2],
            g_FH2ProducerRequestWords[i + 3]);
    }

    FH2_Log("ROADTRIP REQUEST VTABLE SNAPSHOT: vt=0x%08X", g_FH2ProducerRequestVtable);
    for (DWORD i = 0; i < FH2_PRODUCER_VT_WORDS; i += 4)
    {
        FH2_Log("ROADTRIP REQVT +0x%02X: %08X %08X %08X %08X",
            i * 4,
            g_FH2ProducerVtableWords[i + 0],
            g_FH2ProducerVtableWords[i + 1],
            g_FH2ProducerVtableWords[i + 2],
            g_FH2ProducerVtableWords[i + 3]);
    }
}


// -----------------------------------------------------------------------------
// v0.6.2 active-request baseline/completion trace
// -----------------------------------------------------------------------------
#define FH2_REQUEST_TRACE_WORDS 256
#define FH2_REQUEST_TRACE_VT_WORDS 64

// 0 = waiting for active request, 1 = baseline captured,
// 3 = completion capture in progress, 2 = completion captured / ready to log.
static volatile LONG g_FH2RequestTraceState = 0;
static DWORD g_FH2RequestBaselineCall = 0;
static DWORD g_FH2RequestCompletionCall = 0;
static DWORD g_FH2RequestBaselinePtr = 0;
static DWORD g_FH2RequestCompletionPtr = 0;
static DWORD g_FH2RequestBaselineVtable = 0;
static DWORD g_FH2RequestCompletionVtable = 0;
static DWORD g_FH2RequestBaselineWords[FH2_REQUEST_TRACE_WORDS];
static DWORD g_FH2RequestCompletionWords[FH2_REQUEST_TRACE_WORDS];
static DWORD g_FH2RequestVtableWords[FH2_REQUEST_TRACE_VT_WORDS];
static BYTE g_FH2RequestCompletion281 = 0;
static BYTE g_FH2RequestCompletion282 = 0;
static BYTE g_FH2RequestCompletion1EC = 0;
static BYTE g_FH2RequestCompletion1ED = 0;
static BOOL g_FH2RequestTraceLogged = FALSE;


// -----------------------------------------------------------------------------
// v0.6.3 request pointee/payload trace
// -----------------------------------------------------------------------------
#define FH2_PAYLOAD_SCAN_REQ_WORDS 128   // first 0x200 bytes of request
#define FH2_PAYLOAD_MAX_PTRS 32
#define FH2_PAYLOAD_WORDS_PER_PTR 32     // first 0x80 bytes behind each pointer

static DWORD g_FH2PayloadPtrCount = 0;
static DWORD g_FH2PayloadReqOffset[FH2_PAYLOAD_MAX_PTRS];
static DWORD g_FH2PayloadPtr[FH2_PAYLOAD_MAX_PTRS];
static DWORD g_FH2PayloadBaseline[FH2_PAYLOAD_MAX_PTRS][FH2_PAYLOAD_WORDS_PER_PTR];
static DWORD g_FH2PayloadCompletion[FH2_PAYLOAD_MAX_PTRS][FH2_PAYLOAD_WORDS_PER_PTR];
static BOOL  g_FH2PayloadCompletionCaptured = FALSE;
static BOOL  g_FH2PayloadLogged = FALSE;

static BOOL FH2_IsLikelyHeapPointer(DWORD p)
{
    if (p & 3)
        return FALSE;
    return (p >= 0x20000000 && p < 0x40000000);
}

static VOID FH2_CapturePayloadBaseline(DWORD request)
{
    g_FH2PayloadPtrCount = 0;
    g_FH2PayloadCompletionCaptured = FALSE;
    g_FH2PayloadLogged = FALSE;

    for (DWORD i = 0; i < FH2_PAYLOAD_SCAN_REQ_WORDS && g_FH2PayloadPtrCount < FH2_PAYLOAD_MAX_PTRS; ++i)
    {
        DWORD p = *((volatile DWORD*)(request + (i * 4)));
        if (!FH2_IsLikelyHeapPointer(p))
            continue;

        BOOL duplicate = FALSE;
        for (DWORD j = 0; j < g_FH2PayloadPtrCount; ++j)
        {
            if (g_FH2PayloadPtr[j] == p)
            {
                duplicate = TRUE;
                break;
            }
        }
        if (duplicate)
            continue;

        DWORD slot = g_FH2PayloadPtrCount++;
        g_FH2PayloadReqOffset[slot] = i * 4;
        g_FH2PayloadPtr[slot] = p;
        for (DWORD w = 0; w < FH2_PAYLOAD_WORDS_PER_PTR; ++w)
            g_FH2PayloadBaseline[slot][w] = *((volatile DWORD*)(p + (w * 4)));
    }
}

static VOID FH2_CapturePayloadCompletion()
{
    if (g_FH2PayloadCompletionCaptured)
        return;

    for (DWORD slot = 0; slot < g_FH2PayloadPtrCount; ++slot)
    {
        DWORD p = g_FH2PayloadPtr[slot];
        for (DWORD w = 0; w < FH2_PAYLOAD_WORDS_PER_PTR; ++w)
            g_FH2PayloadCompletion[slot][w] = *((volatile DWORD*)(p + (w * 4)));
    }
    g_FH2PayloadCompletionCaptured = TRUE;
}

static VOID FH2_LogPayloadTraceIfReady()
{
    if (g_FH2PayloadLogged || !g_FH2PayloadCompletionCaptured)
        return;

    g_FH2PayloadLogged = TRUE;
    FH2_Log("ROADTRIP PAYLOAD TRACE: request=0x%08X ptrs=%u", g_FH2RequestBaselinePtr, g_FH2PayloadPtrCount);

    DWORD changedPtrs = 0;
    DWORD changedWords = 0;
    for (DWORD slot = 0; slot < g_FH2PayloadPtrCount; ++slot)
    {
        BOOL ptrChanged = FALSE;
        for (DWORD w = 0; w < FH2_PAYLOAD_WORDS_PER_PTR; ++w)
        {
            if (g_FH2PayloadBaseline[slot][w] == g_FH2PayloadCompletion[slot][w])
                continue;

            if (!ptrChanged)
            {
                ptrChanged = TRUE;
                ++changedPtrs;
                FH2_Log("ROADTRIP PAYLOAD PTR: req+0x%03X -> 0x%08X", g_FH2PayloadReqOffset[slot], g_FH2PayloadPtr[slot]);
            }
            FH2_Log("ROADTRIP PAYLOAD DIFF: ptr=0x%08X +0x%02X %08X -> %08X",
                g_FH2PayloadPtr[slot], w * 4,
                g_FH2PayloadBaseline[slot][w], g_FH2PayloadCompletion[slot][w]);
            ++changedWords;
        }
    }
    FH2_Log("ROADTRIP PAYLOAD DIFF SUMMARY: changedPtrs=%u changedWords=%u", changedPtrs, changedWords);

    // Always print the request area around the only three fields that v0.6.4
    // observed changing. This keeps their neighboring pointers/metadata visible.
    FH2_Log("ROADTRIP REQUEST HOT AREA: +0x100..+0x14C");
    for (DWORD off = 0x100; off <= 0x14C; off += 0x10)
    {
        DWORD i = off / 4;
        FH2_Log("ROADTRIP REQUEST HOT +0x%03X: %08X %08X %08X %08X",
            off,
            g_FH2RequestCompletionWords[i + 0],
            g_FH2RequestCompletionWords[i + 1],
            g_FH2RequestCompletionWords[i + 2],
            g_FH2RequestCompletionWords[i + 3]);
    }
}

static VOID FH2_CaptureRequestTraceFast(
    DWORD object,
    LONG callNumber,
    BYTE flag281,
    BYTE flag282,
    BYTE flag1EC,
    BYTE flag1ED,
    DWORD request)
{
    if (!object || object != g_FH2RoadTripObject)
        return;

    BYTE playlist = *((volatile BYTE*)(object + 0x280));
    if (playlist < 2 || playlist > 5 || !FH2_IsLikelyReadablePointer(request))
        return;

    LONG state = g_FH2RequestTraceState;
    if (state == 0)
    {
        if (InterlockedCompareExchange(&g_FH2RequestTraceState, 1, 0) != 0)
            return;

        g_FH2RequestBaselineCall = (DWORD)callNumber;
        g_FH2RequestBaselinePtr = request;
        g_FH2RequestBaselineVtable = *((volatile DWORD*)request);

        DWORD i;
        for (i = 0; i < FH2_REQUEST_TRACE_WORDS; ++i)
            g_FH2RequestBaselineWords[i] = *((volatile DWORD*)(request + (i * 4)));

        if (FH2_IsLikelyReadablePointer(g_FH2RequestBaselineVtable))
        {
            for (i = 0; i < FH2_REQUEST_TRACE_VT_WORDS; ++i)
                g_FH2RequestVtableWords[i] = *((volatile DWORD*)(g_FH2RequestBaselineVtable + (i * 4)));
        }
        else
        {
            for (i = 0; i < FH2_REQUEST_TRACE_VT_WORDS; ++i)
                g_FH2RequestVtableWords[i] = 0;
        }

        FH2_CapturePayloadBaseline(request);
        return;
    }

    if (state != 1 || (!flag281 && !flag282))
        return;

    if (InterlockedCompareExchange(&g_FH2RequestTraceState, 3, 1) != 1)
        return;

    g_FH2RequestCompletionCall = (DWORD)callNumber;
    g_FH2RequestCompletionPtr = request;
    g_FH2RequestCompletionVtable = *((volatile DWORD*)request);
    g_FH2RequestCompletion281 = flag281;
    g_FH2RequestCompletion282 = flag282;
    g_FH2RequestCompletion1EC = flag1EC;
    g_FH2RequestCompletion1ED = flag1ED;

    for (DWORD i = 0; i < FH2_REQUEST_TRACE_WORDS; ++i)
        g_FH2RequestCompletionWords[i] = *((volatile DWORD*)(request + (i * 4)));

    FH2_CapturePayloadCompletion();
    InterlockedExchange(&g_FH2RequestTraceState, 2);
}

static VOID FH2_LogRequestTraceIfReady()
{
    if (g_FH2RequestTraceLogged || g_FH2RequestTraceState != 2)
        return;

    g_FH2RequestTraceLogged = TRUE;
    FH2_Log("ROADTRIP REQUEST TRACE: baselineCall=%u completionCall=%u baselineReq=0x%08X completionReq=0x%08X baselineVT=0x%08X completionVT=0x%08X",
        g_FH2RequestBaselineCall, g_FH2RequestCompletionCall,
        g_FH2RequestBaselinePtr, g_FH2RequestCompletionPtr,
        g_FH2RequestBaselineVtable, g_FH2RequestCompletionVtable);
    FH2_Log("ROADTRIP REQUEST COMPLETION FLAGS: +281=%u +282=%u +1EC=%u +1ED=%u",
        g_FH2RequestCompletion281, g_FH2RequestCompletion282,
        g_FH2RequestCompletion1EC, g_FH2RequestCompletion1ED);

    DWORD changes = 0;
    for (DWORD i = 0; i < FH2_REQUEST_TRACE_WORDS; ++i)
    {
        if (g_FH2RequestBaselineWords[i] == g_FH2RequestCompletionWords[i])
            continue;
        FH2_Log("ROADTRIP REQUEST DIFF: +0x%03X %08X -> %08X",
            i * 4, g_FH2RequestBaselineWords[i], g_FH2RequestCompletionWords[i]);
        ++changes;
    }
    FH2_Log("ROADTRIP REQUEST DIFF SUMMARY: changes=%u", changes);

    FH2_Log("ROADTRIP REQUEST VTABLE: ptr=0x%08X", g_FH2RequestBaselineVtable);
    for (DWORD i = 0; i < FH2_REQUEST_TRACE_VT_WORDS; i += 4)
    {
        FH2_Log("ROADTRIP REQUEST VT +0x%02X: %08X %08X %08X %08X",
            i * 4,
            g_FH2RequestVtableWords[i + 0],
            g_FH2RequestVtableWords[i + 1],
            g_FH2RequestVtableWords[i + 2],
            g_FH2RequestVtableWords[i + 3]);
    }
}

__declspec(naked) VOID FH2_ProducerHook_828E77F4()
{
    __asm
    {
        stwu    r1, -0xA0(r1)
        stw     r0,  0x20(r1)
        stw     r3,  0x24(r1)
        stw     r4,  0x28(r1)
        stw     r5,  0x2C(r1)
        stw     r6,  0x30(r1)
        stw     r7,  0x34(r1)
        stw     r8,  0x38(r1)
        stw     r9,  0x3C(r1)
        stw     r10, 0x40(r1)
        stw     r11, 0x44(r1)
        stw     r12, 0x48(r1)
        mflr    r0
        stw     r0,  0x4C(r1)
        mfctr   r0
        stw     r0,  0x50(r1)
        mfxer   r0
        stw     r0,  0x54(r1)

        mr      r3, r31
        mr      r4, r29
        lis     r5, 0x828E
        ori     r5, r5, 0x77F4
        mr      r6, r30
        lwz     r7, 0x28(r1)
        bl      FH2_RecordCompletionProducer

        lwz     r0,  0x54(r1)
        mtxer   r0
        lwz     r0,  0x50(r1)
        mtctr   r0
        lwz     r0,  0x4C(r1)
        mtlr    r0
        lwz     r3,  0x24(r1)
        lwz     r4,  0x28(r1)
        lwz     r5,  0x2C(r1)
        lwz     r6,  0x30(r1)
        lwz     r7,  0x34(r1)
        lwz     r8,  0x38(r1)
        lwz     r9,  0x3C(r1)
        lwz     r10, 0x40(r1)
        lwz     r11, 0x44(r1)
        lwz     r12, 0x48(r1)
        lwz     r0,  0x20(r1)
        addi    r1, r1, 0xA0

        stb     r29, 0x281(r31)
        addi    r30, r31, 0x198
        mr      r3, r30
        lis     r11, 0x82D8
        ori     r11, r11, 0x7E08
        mtctr   r11
        bctrl

        lis     r11, 0x828E
        ori     r11, r11, 0x7804
        mtctr   r11
        bctr
    }
}

__declspec(naked) VOID FH2_ProducerHook_828E783C()
{
    __asm
    {
        stwu    r1, -0xA0(r1)
        stw     r0,  0x20(r1)
        stw     r3,  0x24(r1)
        stw     r4,  0x28(r1)
        stw     r5,  0x2C(r1)
        stw     r6,  0x30(r1)
        stw     r7,  0x34(r1)
        stw     r8,  0x38(r1)
        stw     r9,  0x3C(r1)
        stw     r10, 0x40(r1)
        stw     r11, 0x44(r1)
        stw     r12, 0x48(r1)
        mflr    r0
        stw     r0,  0x4C(r1)
        mfctr   r0
        stw     r0,  0x50(r1)
        mfxer   r0
        stw     r0,  0x54(r1)

        mr      r3, r31
        li      r4, 1
        lis     r5, 0x828E
        ori     r5, r5, 0x7844
        mr      r6, r30
        lwz     r7, 0x44(r1)
        bl      FH2_RecordCompletionProducer

        lwz     r0,  0x54(r1)
        mtxer   r0
        lwz     r0,  0x50(r1)
        mtctr   r0
        lwz     r0,  0x4C(r1)
        mtlr    r0
        lwz     r3,  0x24(r1)
        lwz     r4,  0x28(r1)
        lwz     r5,  0x2C(r1)
        lwz     r6,  0x30(r1)
        lwz     r7,  0x34(r1)
        lwz     r8,  0x38(r1)
        lwz     r9,  0x3C(r1)
        lwz     r10, 0x40(r1)
        lwz     r11, 0x44(r1)
        lwz     r12, 0x48(r1)
        lwz     r0,  0x20(r1)
        addi    r1, r1, 0xA0

        addi    r3, r3, 0x198
        mr      r4, r30
        li      r10, 1
        stb     r10, 0x281(r31)
        lis     r11, 0x82D8
        ori     r11, r11, 0x7E08
        mtctr   r11
        bctrl

        lis     r11, 0x828E
        ori     r11, r11, 0x784C
        mtctr   r11
        bctr
    }
}

__declspec(naked) VOID FH2_ProducerHook_828E78B4()
{
    __asm
    {
        stwu    r1, -0xA0(r1)
        stw     r0,  0x20(r1)
        stw     r3,  0x24(r1)
        stw     r4,  0x28(r1)
        stw     r5,  0x2C(r1)
        stw     r6,  0x30(r1)
        stw     r7,  0x34(r1)
        stw     r8,  0x38(r1)
        stw     r9,  0x3C(r1)
        stw     r10, 0x40(r1)
        stw     r11, 0x44(r1)
        stw     r12, 0x48(r1)
        mflr    r0
        stw     r0,  0x4C(r1)
        mfctr   r0
        stw     r0,  0x50(r1)
        mfxer   r0
        stw     r0,  0x54(r1)

        mr      r3, r31
        li      r4, 1
        lis     r5, 0x828E
        ori     r5, r5, 0x78B8
        mr      r6, r30
        lwz     r7, 0x28(r1)
        bl      FH2_RecordCompletionProducer

        lwz     r0,  0x54(r1)
        mtxer   r0
        lwz     r0,  0x50(r1)
        mtctr   r0
        lwz     r0,  0x4C(r1)
        mtlr    r0
        lwz     r3,  0x24(r1)
        lwz     r4,  0x28(r1)
        lwz     r5,  0x2C(r1)
        lwz     r6,  0x30(r1)
        lwz     r7,  0x34(r1)
        lwz     r8,  0x38(r1)
        lwz     r9,  0x3C(r1)
        lwz     r10, 0x40(r1)
        lwz     r11, 0x44(r1)
        lwz     r12, 0x48(r1)
        lwz     r0,  0x20(r1)
        addi    r1, r1, 0xA0

        addi    r3, r3, 0x198
        li      r10, 1
        stb     r10, 0x281(r31)
        lis     r11, 0x82D8
        ori     r11, r11, 0x7E08
        mtctr   r11
        bctrl
        lis     r11, 0x8345

        lis     r10, 0x828E
        ori     r10, r10, 0x78C4
        mtctr   r10
        bctr
    }
}

__declspec(naked) VOID FH2_ProducerHook_828E9F78()
{
    __asm
    {
        stwu    r1, -0xA0(r1)
        stw     r0,  0x20(r1)
        stw     r3,  0x24(r1)
        stw     r4,  0x28(r1)
        stw     r5,  0x2C(r1)
        stw     r6,  0x30(r1)
        stw     r7,  0x34(r1)
        stw     r8,  0x38(r1)
        stw     r9,  0x3C(r1)
        stw     r10, 0x40(r1)
        stw     r11, 0x44(r1)
        stw     r12, 0x48(r1)
        mflr    r0
        stw     r0,  0x4C(r1)
        mfctr   r0
        stw     r0,  0x50(r1)
        mfxer   r0
        stw     r0,  0x54(r1)

        mr      r3, r31
        li      r4, 1
        lis     r5, 0x828E
        ori     r5, r5, 0x9F7C
        mr      r6, r30
        lwz     r7, 0x28(r1)
        bl      FH2_RecordCompletionProducer

        lwz     r0,  0x54(r1)
        mtxer   r0
        lwz     r0,  0x50(r1)
        mtctr   r0
        lwz     r0,  0x4C(r1)
        mtlr    r0
        lwz     r3,  0x24(r1)
        lwz     r4,  0x28(r1)
        lwz     r5,  0x2C(r1)
        lwz     r6,  0x30(r1)
        lwz     r7,  0x34(r1)
        lwz     r8,  0x38(r1)
        lwz     r9,  0x3C(r1)
        lwz     r10, 0x40(r1)
        lwz     r11, 0x44(r1)
        lwz     r12, 0x48(r1)
        lwz     r0,  0x20(r1)
        addi    r1, r1, 0xA0

        addi    r3, r31, 0x198
        li      r11, 1
        stb     r11, 0x281(r31)
        lis     r11, 0x82D8
        ori     r11, r11, 0x7E08
        mtctr   r11
        bctrl
        lis     r11, 0x8345

        lis     r10, 0x828E
        ori     r10, r10, 0x9F88
        mtctr   r10
        bctr
    }
}

__declspec(naked) VOID FH2_ProducerHook_8291729C()
{
    __asm
    {
        stwu    r1, -0xA0(r1)
        stw     r0,  0x20(r1)
        stw     r3,  0x24(r1)
        stw     r4,  0x28(r1)
        stw     r5,  0x2C(r1)
        stw     r6,  0x30(r1)
        stw     r7,  0x34(r1)
        stw     r8,  0x38(r1)
        stw     r9,  0x3C(r1)
        stw     r10, 0x40(r1)
        stw     r11, 0x44(r1)
        stw     r12, 0x48(r1)
        mflr    r0
        stw     r0,  0x4C(r1)
        mfctr   r0
        stw     r0,  0x50(r1)
        mfxer   r0
        stw     r0,  0x54(r1)

        mr      r3, r31
        mr      r4, r27
        lis     r5, 0x8291
        ori     r5, r5, 0x729C
        mr      r6, r26
        mr      r7, r30
        bl      FH2_RecordCompletionProducer

        lwz     r0,  0x54(r1)
        mtxer   r0
        lwz     r0,  0x50(r1)
        mtctr   r0
        lwz     r0,  0x4C(r1)
        mtlr    r0
        lwz     r3,  0x24(r1)
        lwz     r4,  0x28(r1)
        lwz     r5,  0x2C(r1)
        lwz     r6,  0x30(r1)
        lwz     r7,  0x34(r1)
        lwz     r8,  0x38(r1)
        lwz     r9,  0x3C(r1)
        lwz     r10, 0x40(r1)
        lwz     r11, 0x44(r1)
        lwz     r12, 0x48(r1)
        lwz     r0,  0x20(r1)
        addi    r1, r1, 0xA0

        stb     r27, 0x281(r31)
        stw     r26, 0x26C(r31)
        lis     r11, 0x8345
        mr      r3, r31

        lis     r10, 0x8291
        ori     r10, r10, 0x72AC
        mtctr   r10
        bctr
    }
}

static VOID FH2_ScanRoadTrip282StoresBrief(PLDR_DATA_TABLE_ENTRY module)
{
    if (!module || !module->ImageBase || module->SizeOfNtImage < 4)
        return;

    FH2_Log("ROADTRIP E528 ROUTINE CODE: begin 0x8283E508..0x8283E590");
    for (DWORD code = 0x8283E508; code <= 0x8283E590; code += 4)
        FH2_Log("ROADTRIP E528 ROUTINE CODE: 0x%08X = 0x%08X", code, *((DWORD*)code));
    FH2_Log("ROADTRIP E528 ROUTINE CODE: end");

    DWORD start = (DWORD)module->ImageBase;
    DWORD end = start + module->SizeOfNtImage;
    DWORD matches = 0;
    for (DWORD address = start; address + 4 <= end && matches < 32; address += 4)
    {
        DWORD instruction = *((DWORD*)address);
        if ((instruction >> 26) != 38)
            continue;
        if ((WORD)(instruction & 0xFFFF) != 0x0282)
            continue;

        DWORD rs = (instruction >> 21) & 0x1F;
        DWORD ra = (instruction >> 16) & 0x1F;
        DWORD prev = (address >= start + 4) ? *((DWORD*)(address - 4)) : 0;
        DWORD next = (address + 8 <= end) ? *((DWORD*)(address + 4)) : 0;
        FH2_Log("ROADTRIP +282 STORE: at 0x%08X stb r%u,0x0282(r%u) prev=%08X next=%08X",
            address, rs, ra, prev, next);
        DWORD winStart = (address >= start + 0x40) ? address - 0x40 : start;
        DWORD winEnd = address + 0x60;
        if (winEnd + 4 > end)
            winEnd = end - 4;
        FH2_Log("ROADTRIP +282 CODE: begin 0x%08X..0x%08X around 0x%08X", winStart, winEnd, address);
        for (DWORD a = winStart; a <= winEnd; a += 4)
            FH2_Log("ROADTRIP +282 CODE: %s0x%08X = 0x%08X", (a == address) ? "> " : "  ", a, *((DWORD*)a));
        FH2_Log("ROADTRIP +282 CODE: end");
        ++matches;
    }
    FH2_Log("ROADTRIP +282 STORE SCAN: matches=%u", matches);
}

static const char* FH2_StoreOpcodeName(DWORD opcode)
{
    switch (opcode)
    {
    case 36: return "stw";
    case 37: return "stwu";
    case 38: return "stb";
    case 39: return "stbu";
    case 44: return "sth";
    case 45: return "sthu";
    default: return "store?";
    }
}

static DWORD FH2_StoreOpcodeWidth(DWORD opcode)
{
    if (opcode == 36 || opcode == 37)
        return 4;
    if (opcode == 44 || opcode == 45)
        return 2;
    if (opcode == 38 || opcode == 39)
        return 1;
    return 0;
}

static VOID FH2_ScanRoadTripOverlappingStores(PLDR_DATA_TABLE_ENTRY module)
{
    if (!module || !module->ImageBase || module->SizeOfNtImage < 4)
        return;

    DWORD start = (DWORD)module->ImageBase;
    DWORD end = start + module->SizeOfNtImage;
    DWORD matches = 0;
    DWORD detailed = 0;

    FH2_Log("ROADTRIP OVERLAP STORE SCAN: looking for direct stores whose displacement range overlaps +0x281/+0x282.");

    for (DWORD address = start; address + 4 <= end && matches < 160; address += 4)
    {
        DWORD instruction = *((DWORD*)address);
        DWORD opcode = instruction >> 26;
        DWORD width = FH2_StoreOpcodeWidth(opcode);
        if (!width)
            continue;

        SHORT signedDisp = (SHORT)(instruction & 0xFFFF);
        LONG first = (LONG)signedDisp;
        LONG last = first + (LONG)width - 1;
        if (last < 0x281 || first > 0x282)
            continue;

        DWORD rs = (instruction >> 21) & 0x1F;
        DWORD ra = (instruction >> 16) & 0x1F;

        FH2_Log("ROADTRIP OVERLAP STORE: at 0x%08X %s r%u,0x%04X(r%u) width=%u instruction=%08X",
            address, FH2_StoreOpcodeName(opcode), rs, (WORD)signedDisp, ra, width, instruction);
        ++matches;

        BOOL focus = (ra == 31) || (address >= 0x82700000 && address < 0x829A0000);
        if (focus && detailed < 64)
        {
            DWORD winStart = (address >= start + 0x24) ? address - 0x24 : start;
            DWORD winEnd = address + 0x30;
            if (winEnd + 4 > end)
                winEnd = end - 4;

            FH2_Log("ROADTRIP OVERLAP CODE: begin 0x%08X..0x%08X around 0x%08X", winStart, winEnd, address);
            for (DWORD a = winStart; a <= winEnd; a += 4)
                FH2_Log("ROADTRIP OVERLAP CODE: %s0x%08X = 0x%08X", (a == address) ? "> " : "  ", a, *((DWORD*)a));
            FH2_Log("ROADTRIP OVERLAP CODE: end");
            ++detailed;
        }
    }

    FH2_Log("ROADTRIP OVERLAP STORE SCAN: matches=%u detailedWindows=%u", matches, detailed);
}


// -----------------------------------------------------------------------------
// v0.7.3 static completion-writer map
//
// v0.7.2 proved the live request's +0x114 status changes to 0x21/0x22 at the
// exact completion pulse, while the request vtable contains no obvious direct
// writer for +0x114.  Scan the loaded title image for direct D-form stores to
// +0x114 and +0x64.  This is read-only: it does not patch any candidate.
// -----------------------------------------------------------------------------
static BOOL FH2_HasNearbyStatusConstant(DWORD address, DWORD imageStart)
{
    DWORD begin = (address >= imageStart + 0x80) ? address - 0x80 : imageStart;
    for (DWORD a = begin; a < address; a += 4)
    {
        DWORD insn = *((volatile DWORD*)a);
        DWORD opcode = insn >> 26;
        DWORD ra = (insn >> 16) & 0x1F;
        WORD imm = (WORD)(insn & 0xFFFF);

        // addi rD,r0,imm is the usual PPC "li rD,imm" encoding.
        if (opcode == 14 && ra == 0 && (imm == 0x0021 || imm == 0x0022))
            return TRUE;
    }
    return FALSE;
}

static VOID FH2_LogStaticStoreWindow(PLDR_DATA_TABLE_ENTRY module, DWORD center,
    WORD wanted, const char* label)
{
    if (!module || !module->ImageBase || module->SizeOfNtImage < 4)
        return;

    DWORD start = (DWORD)module->ImageBase;
    DWORD end = start + module->SizeOfNtImage;
    DWORD winStart = (center >= start + 0x30) ? center - 0x30 : start;
    DWORD winEnd = center + 0x40;
    if (winEnd + 4 > end)
        winEnd = end - 4;

    FH2_Log("ROADTRIP %s CODE: begin 0x%08X..0x%08X around store +0x%04X at 0x%08X",
        label, winStart, winEnd, wanted, center);
    for (DWORD a = winStart; a <= winEnd; a += 4)
        FH2_Log("ROADTRIP %s CODE: %s0x%08X = 0x%08X",
            label, (a == center) ? "> " : "  ", a, *((volatile DWORD*)a));
    FH2_Log("ROADTRIP %s CODE: end", label);
}

static VOID FH2_ScanExactStoreDisplacement(PLDR_DATA_TABLE_ENTRY module,
    WORD wanted, const char* label, BOOL commonOffset)
{
    if (!module || !module->ImageBase || module->SizeOfNtImage < 4)
        return;

    DWORD start = (DWORD)module->ImageBase;
    DWORD end = start + module->SizeOfNtImage;
    DWORD matches = 0;
    DWORD logged = 0;
    DWORD detailed = 0;

    FH2_Log("ROADTRIP %s STORE SCAN: looking for direct stores to displacement +0x%04X.",
        label, wanted);

    for (DWORD address = start; address + 4 <= end; address += 4)
    {
        DWORD instruction = *((volatile DWORD*)address);
        DWORD opcode = instruction >> 26;
        if (!FH2_StoreOpcodeWidth(opcode))
            continue;
        if ((WORD)(instruction & 0xFFFF) != wanted)
            continue;

        ++matches;
        DWORD rs = (instruction >> 21) & 0x1F;
        DWORD ra = (instruction >> 16) & 0x1F;
        BOOL nearStatus = FH2_HasNearbyStatusConstant(address, start);
        BOOL inFocusRange = (address >= 0x82700000 && address < 0x82A00000);

        // +0x64 is common across unrelated structures, so keep its one-line
        // output focused.  +0x114 is rare enough to list broadly.
        BOOL logLine = !commonOffset || nearStatus || inFocusRange;
        if (logLine && logged < 256)
        {
            FH2_Log("ROADTRIP %s STORE: at 0x%08X %s r%u,0x%04X(r%u) width=%u near21or22=%u instruction=%08X",
                label, address, FH2_StoreOpcodeName(opcode), rs, wanted, ra,
                FH2_StoreOpcodeWidth(opcode), nearStatus ? 1 : 0, instruction);
            ++logged;
        }

        // Dump detailed windows for every +0x114 store (capped), and for +0x64
        // stores that sit near an explicit 0x21/0x22 constant.  These are the
        // highest-value candidates for the completion status writer.
        BOOL wantDetail = (!commonOffset) || nearStatus;
        if (wantDetail && detailed < 96)
        {
            FH2_LogStaticStoreWindow(module, address, wanted, label);
            ++detailed;
        }
    }

    FH2_Log("ROADTRIP %s STORE SCAN: matches=%u logged=%u detailedWindows=%u",
        label, matches, logged, detailed);
}

static VOID FH2_DumpCandidateWindow(const char* label, DWORD start, DWORD end)
{
    FH2_Log("ROADTRIP %s CANDIDATE CODE: begin 0x%08X..0x%08X", label, start, end);
    for (DWORD a = start; a <= end; a += 4)
        FH2_Log("ROADTRIP %s CANDIDATE CODE: 0x%08X = 0x%08X", label, a, *((volatile DWORD*)a));
    FH2_Log("ROADTRIP %s CANDIDATE CODE: end", label);
}


// -----------------------------------------------------------------------------
// v0.6.6 Road Trip / request vtable method scan
//
// The v0.6.5 static overlapping-store scan found many unrelated +0x280-range
// stores across the executable, so this build narrows the search to methods
// reachable through the actual live Road Trip object's vtable and the active
// +0x94 request object's vtable.  It does not patch those methods.
// -----------------------------------------------------------------------------
static BOOL g_FH2MethodScanLogged = FALSE;

static BOOL FH2_IsLikelyImageCodePointer(DWORD p)
{
    return (p >= 0x82000000 && p < 0x83700000 && (p & 3) == 0);
}

static BOOL FH2_IsInterestingDFormOpcode(DWORD opcode)
{
    // Integer loads/stores plus common floating-point loads/stores.  We only
    // care about the signed 16-bit displacement field.
    switch (opcode)
    {
    case 32: // lwz
    case 33: // lwzu
    case 34: // lbz
    case 35: // lbzu
    case 36: // stw
    case 37: // stwu
    case 38: // stb
    case 39: // stbu
    case 40: // lhz
    case 41: // lhzu
    case 42: // lha
    case 43: // lhau
    case 44: // sth
    case 45: // sthu
    case 48: // lfs
    case 49: // lfsu
    case 50: // lfd
    case 51: // lfdu
    case 52: // stfs
    case 53: // stfsu
    case 54: // stfd
    case 55: // stfdu
        return TRUE;
    default:
        return FALSE;
    }
}

static BOOL FH2_DisplacementMatches(DWORD instruction, const WORD* wanted, DWORD wantedCount)
{
    DWORD opcode = instruction >> 26;
    if (!FH2_IsInterestingDFormOpcode(opcode))
        return FALSE;

    WORD disp = (WORD)(instruction & 0xFFFF);
    for (DWORD i = 0; i < wantedCount; ++i)
    {
        if (disp == wanted[i])
            return TRUE;
    }
    return FALSE;
}

static VOID FH2_LogVtableMethodOffsetHits(const char* label, DWORD vtable,
    const WORD* wanted, DWORD wantedCount)
{
    if (!FH2_IsLikelyReadablePointer(vtable))
    {
        FH2_Log("%s: invalid vtable 0x%08X", label, vtable);
        return;
    }

    FH2_Log("%s VTABLE: ptr=0x%08X", label, vtable);

    // 0x100 bytes = 64 virtual slots.  This is enough to cover the request
    // vtable we have already observed while keeping the log reasonable.
    for (DWORD slot = 0; slot < 0x100; slot += 4)
    {
        DWORD fn = *((volatile DWORD*)(vtable + slot));
        FH2_Log("%s VT +0x%02X = 0x%08X", label, slot, fn);

        if (!FH2_IsLikelyImageCodePointer(fn))
            continue;

        BOOL hit = FALSE;
        DWORD firstHit = 0;

        // Scan only the first 0x100 bytes of each method.  The goal is to find
        // small getters/setters/state handlers that directly touch the fields
        // we have been tracing.
        for (DWORD off = 0; off < 0x100; off += 4)
        {
            DWORD insn = *((volatile DWORD*)(fn + off));
            if (FH2_DisplacementMatches(insn, wanted, wantedCount))
            {
                hit = TRUE;
                firstHit = fn + off;
                break;
            }

            // Stop at an unconditional blr when encountered early.
            if (insn == 0x4E800020)
                break;
        }

        if (!hit)
            continue;

        FH2_Log("%s METHOD HIT: slot=0x%02X fn=0x%08X firstHit=0x%08X",
            label, slot, fn, firstHit);

        DWORD start = (firstHit >= 0x20) ? firstHit - 0x20 : fn;
        if (start < fn)
            start = fn;
        DWORD end = firstHit + 0x40;

        for (DWORD a = start; a <= end; a += 4)
        {
            DWORD insn = *((volatile DWORD*)a);
            FH2_Log("%s METHOD CODE: %s0x%08X = 0x%08X",
                label, (a == firstHit) ? "> " : "  ", a, insn);
        }
    }
}

static VOID FH2_LogRoadTripAndRequestMethodScans(DWORD object)
{
    if (g_FH2MethodScanLogged || !FH2_IsLikelyReadablePointer(object))
        return;

    DWORD request = *((volatile DWORD*)(object + 0x94));
    if (!FH2_IsLikelyReadablePointer(request))
        return;

    DWORD roadVt = *((volatile DWORD*)object);
    DWORD reqVt = *((volatile DWORD*)request);
    if (!FH2_IsLikelyReadablePointer(roadVt) || !FH2_IsLikelyReadablePointer(reqVt))
        return;

    g_FH2MethodScanLogged = TRUE;

    // Fields directly involved in the Road Trip state machine.
    const WORD roadOffsets[] =
    {
        0x0094, 0x01EC, 0x0280, 0x0281, 0x0282, 0x0283, 0x0284
    };

    // Fields that changed in every captured request completion, plus the two
    // child pointers whose +0x64 words change in lockstep with completion.
    const WORD reqOffsets[] =
    {
        0x0114, 0x0128, 0x012C, 0x0170, 0x0184
    };

    FH2_Log("ROADTRIP METHOD TRACE: obj=0x%08X roadVT=0x%08X request=0x%08X reqVT=0x%08X",
        object, roadVt, request, reqVt);

    FH2_LogVtableMethodOffsetHits("ROADTRIP", roadVt,
        roadOffsets, sizeof(roadOffsets) / sizeof(roadOffsets[0]));
    FH2_LogVtableMethodOffsetHits("REQUEST", reqVt,
        reqOffsets, sizeof(reqOffsets) / sizeof(reqOffsets[0]));

    FH2_Log("ROADTRIP METHOD TRACE: complete");
}

static BOOL FH2_IsLikelyRoadTripObjectRange(DWORD object)
{
    // Retail FH2 uses both heap-style 0x2xxxxxxx objects and image/static
    // 0x8xxxxxxx objects. Earlier builds only accepted 0x2xxxxxxx/0x8xxxxxxx. Hardware capture
    // proved this exact Road Trip object lives in the 0x4xxxxxxx arena too.
    if (object & 3)
        return FALSE;
    if (object >= 0x20000000 && object < 0x40000000)
        return TRUE;
    if (object >= 0x40000000 && object < 0x50000000)
        return TRUE;
    if (object >= 0x80000000 && object < 0x90000000)
        return TRUE;
    return FALSE;
}

// v1.0.50 build 3: the range check above says nothing about whether the page is still mapped.  After the game freed the Road Trip object the tick read
// *(object) -> access violation (caught by our __try, but a debugger / xbWatson sees every one as a first-chance exception and stops there).  Also require
// that the whole object span is mapped (same test the selection hook already uses).
static BOOL FH2_IsLikelyRoadTripObject(DWORD object)
{
    if (!FH2_IsLikelyRoadTripObjectRange(object))
        return FALSE;
    return FH2_IsLikelyReadablePointer(object);
}


// -----------------------------------------------------------------------------
// v0.7.0 request-status success experiment
//
// Every captured Road Trip failure changes request+0x114 from 0 to 0x21/0x22,
// and the two child payloads at request+0x170/+0x184 receive the same value at
// +0x64.  This happens at the exact +0x281/+0x282 completion pulse, BEFORE the
// retail dispatcher consumes the Road Trip result.  v0.7.0 changes only those
// repeatedly-observed failure/status words back to zero and leaves the retail
// completion branch and dispatcher untouched.
// -----------------------------------------------------------------------------
static volatile DWORD g_FH2StatusZeroArmedRequest = 0;
static volatile LONG  g_FH2StatusZeroApplied = 0;
static volatile LONG  g_FH2StatusZeroReady = 0;
static BOOL           g_FH2StatusZeroLogged = FALSE;
static DWORD          g_FH2StatusZeroCall = 0;
static DWORD          g_FH2StatusZeroRequest = 0;
static DWORD          g_FH2StatusZeroStatusBefore = 0;
static DWORD          g_FH2StatusZeroStatusAfter = 0;
static DWORD          g_FH2StatusZeroChild170 = 0;
static DWORD          g_FH2StatusZeroChild184 = 0;
static DWORD          g_FH2StatusZeroChild170Before = 0xFFFFFFFF;
static DWORD          g_FH2StatusZeroChild184Before = 0xFFFFFFFF;
static DWORD          g_FH2StatusZeroChild170After = 0xFFFFFFFF;
static DWORD          g_FH2StatusZeroChild184After = 0xFFFFFFFF;
static BYTE           g_FH2StatusZeroPlaylist = 0;

static BOOL FH2_IsExactRoadTripObject(DWORD object)
{
    if (!FH2_IsLikelyRoadTripObject(object))
        return FALSE;
    return (*((volatile DWORD*)object) == 0x820728D4);
}

static VOID FH2_ApplyRequestStatusZeroFast(DWORD object, LONG callNumber,
    BYTE flag281, BYTE flag282, DWORD request)
{
    if (!FH2_IsExactRoadTripObject(object))
        return;

    BYTE playlist = *((volatile BYTE*)(object + 0x280));
    if (playlist < 2 || playlist > 5 || !FH2_IsLikelyReadablePointer(request))
        return;

    DWORD requestVt = *((volatile DWORD*)request);
    if (requestVt != 0x8205D7C4)
        return;

    // Arm/re-arm on the live in-progress request, before the completion pulse.
    if (!flag281)
    {
        if (g_FH2StatusZeroArmedRequest != request)
        {
            g_FH2StatusZeroArmedRequest = request;
            InterlockedExchange(&g_FH2StatusZeroApplied, 0);
            InterlockedExchange(&g_FH2StatusZeroReady, 0);
            g_FH2StatusZeroLogged = FALSE;
        }
        return;
    }

    // Only touch the exact retail completion pulse that has repeatedly lined up
    // with Server Unavailable.  +0x282 is also 1 in every clean capture.
    if (!flag282 || g_FH2StatusZeroArmedRequest != request)
        return;
    if (InterlockedCompareExchange(&g_FH2StatusZeroApplied, 1, 0) != 0)
        return;

    DWORD status = *((volatile DWORD*)(request + 0x114));
    g_FH2StatusZeroCall = (DWORD)callNumber;
    g_FH2StatusZeroRequest = request;
    g_FH2StatusZeroPlaylist = playlist;
    g_FH2StatusZeroStatusBefore = status;

    DWORD child170 = *((volatile DWORD*)(request + 0x170));
    DWORD child184 = *((volatile DWORD*)(request + 0x184));
    g_FH2StatusZeroChild170 = child170;
    g_FH2StatusZeroChild184 = child184;

    if (FH2_IsLikelyReadablePointer(child170))
        g_FH2StatusZeroChild170Before = *((volatile DWORD*)(child170 + 0x64));
    if (FH2_IsLikelyReadablePointer(child184))
        g_FH2StatusZeroChild184Before = *((volatile DWORD*)(child184 + 0x64));

    // 0x21 and 0x22 are the only nonzero completion values observed in all of
    // our clean failure captures.  Do not broadly zero arbitrary request data.
    if (status == 0x21 || status == 0x22)
        *((volatile DWORD*)(request + 0x114)) = 0;

    if (FH2_IsLikelyReadablePointer(child170))
    {
        DWORD v = *((volatile DWORD*)(child170 + 0x64));
        if (v == 0x21 || v == 0x22)
            *((volatile DWORD*)(child170 + 0x64)) = 0;
        g_FH2StatusZeroChild170After = *((volatile DWORD*)(child170 + 0x64));
    }

    if (FH2_IsLikelyReadablePointer(child184))
    {
        DWORD v = *((volatile DWORD*)(child184 + 0x64));
        if (v == 0x21 || v == 0x22)
            *((volatile DWORD*)(child184 + 0x64)) = 0;
        g_FH2StatusZeroChild184After = *((volatile DWORD*)(child184 + 0x64));
    }

    g_FH2StatusZeroStatusAfter = *((volatile DWORD*)(request + 0x114));
    InterlockedExchange(&g_FH2StatusZeroReady, 1);
}

static VOID FH2_LogRequestStatusZeroIfReady()
{
    if (g_FH2StatusZeroLogged || !g_FH2StatusZeroReady)
        return;

    g_FH2StatusZeroLogged = TRUE;
    FH2_Log("ROADTRIP STATUS ZERO: call=%u playlist=%u request=0x%08X req+114 %08X->%08X",
        g_FH2StatusZeroCall, g_FH2StatusZeroPlaylist, g_FH2StatusZeroRequest,
        g_FH2StatusZeroStatusBefore, g_FH2StatusZeroStatusAfter);
    FH2_Log("ROADTRIP STATUS ZERO CHILDREN: +170=0x%08X child+64 %08X->%08X; +184=0x%08X child+64 %08X->%08X",
        g_FH2StatusZeroChild170, g_FH2StatusZeroChild170Before, g_FH2StatusZeroChild170After,
        g_FH2StatusZeroChild184, g_FH2StatusZeroChild184Before, g_FH2StatusZeroChild184After);
}


// -----------------------------------------------------------------------------
// v0.6.7 exact Road Trip completion-chain instrumentation
//
// Runtime disassembly from v0.6.6 showed 0x82FEAF10 does:
//   request = owner->+0x94
//   if (request->vfunc_3C())
//       request->vfunc_44()
//
// We patch ONLY the two indirect-call sequences inside 0x82FEAF10.  The proxy
// resolves the original target dynamically from the live object's vtable, calls
// it unchanged, and records the return/state only when the object is the active
// Road Trip +0x94 request.  No file I/O occurs in these proxies.
// -----------------------------------------------------------------------------
typedef DWORD (*FH2_VFUNC1)(DWORD object);

static volatile LONG  g_FH2ChainPollCalls = 0;
static volatile DWORD g_FH2ChainActiveRequest = 0;
static volatile DWORD g_FH2ChainPollLastResult = 0xFFFFFFFF;
static volatile DWORD g_FH2ChainPollLastTarget = 0;
static volatile DWORD g_FH2ChainPollLastNested94 = 0;
static volatile DWORD g_FH2ChainPollLastNestedVtable = 0;
static volatile LONG  g_FH2ChainPollLastChangeCall = 0;
static volatile LONG  g_FH2ChainPollLastChangeTapCall = 0;
static volatile LONG  g_FH2ChainPollChangeSerial = 0;
static LONG           g_FH2ChainPollLoggedSerial = -1;
static volatile LONG  g_FH2ChainFirstTruePollCall = 0;
static volatile LONG  g_FH2ChainFirstTrueTapCall = 0;

#define FH2_CHAIN_REQ_START 0x80
#define FH2_CHAIN_REQ_END   0x1A0
#define FH2_CHAIN_REQ_WORDS (((FH2_CHAIN_REQ_END - FH2_CHAIN_REQ_START) / 4) + 1)
#define FH2_CHAIN_NEST_END  0x100
#define FH2_CHAIN_NEST_WORDS ((FH2_CHAIN_NEST_END / 4) + 1)

static volatile LONG g_FH2ChainProcessState = 0; // 0=armed, 1=capturing, 2=ready
static BOOL  g_FH2ChainProcessLogged = FALSE;
static DWORD g_FH2ChainProcessRequest = 0;
static DWORD g_FH2ChainProcessTarget = 0;
static DWORD g_FH2ChainProcessReturn = 0;
static DWORD g_FH2ChainProcessForcedReturn = 0;
static volatile LONG g_FH2ChainProcessFlipCount = 0;
static DWORD g_FH2ChainProcessTapCall = 0;
static DWORD g_FH2ChainProcessNestedBefore = 0;
static DWORD g_FH2ChainProcessNestedAfter = 0;
static DWORD g_FH2ChainProcessNestedVtBefore = 0;
static DWORD g_FH2ChainProcessNestedVtAfter = 0;
static BYTE  g_FH2ChainProcessRoad281Before = 0;
static BYTE  g_FH2ChainProcessRoad282Before = 0;
static BYTE  g_FH2ChainProcessRoad1ECBefore = 0;
static BYTE  g_FH2ChainProcessRoad281After = 0;
static BYTE  g_FH2ChainProcessRoad282After = 0;
static BYTE  g_FH2ChainProcessRoad1ECAfter = 0;
static DWORD g_FH2ChainReqBefore[FH2_CHAIN_REQ_WORDS];
static DWORD g_FH2ChainReqAfter[FH2_CHAIN_REQ_WORDS];
static DWORD g_FH2ChainNestBefore[FH2_CHAIN_NEST_WORDS];
static DWORD g_FH2ChainNestAfter[FH2_CHAIN_NEST_WORDS];
static BOOL  g_FH2ChainNestBeforeValid = FALSE;
static BOOL  g_FH2ChainNestAfterValid = FALSE;

static BOOL FH2_IsActiveRoadTripRequest(DWORD request)
{
    DWORD road = g_FH2RoadTripObject;
    if (!FH2_IsLikelyRoadTripObject(road) || !FH2_IsLikelyReadablePointer(request))
        return FALSE;

    BYTE playlist = *((volatile BYTE*)(road + 0x280));
    if (playlist < 2 || playlist > 5)
        return FALSE;

    DWORD active = *((volatile DWORD*)(road + 0x94));
    return (active == request);
}

static VOID FH2_ResetCompletionChainForRequest(DWORD request)
{
    g_FH2ChainActiveRequest = request;
    g_FH2ChainPollCalls = 0;
    g_FH2ChainPollLastResult = 0xFFFFFFFF;
    g_FH2ChainPollLastTarget = 0;
    g_FH2ChainPollLastNested94 = 0;
    g_FH2ChainPollLastNestedVtable = 0;
    g_FH2ChainPollLastChangeCall = 0;
    g_FH2ChainPollLastChangeTapCall = 0;
    g_FH2ChainPollChangeSerial = 0;
    g_FH2ChainPollLoggedSerial = -1;
    g_FH2ChainFirstTruePollCall = 0;
    g_FH2ChainFirstTrueTapCall = 0;

    g_FH2ChainProcessState = 0;
    g_FH2ChainProcessLogged = FALSE;
    g_FH2ChainProcessRequest = 0;
    g_FH2ChainProcessTarget = 0;
    g_FH2ChainProcessReturn = 0;
    g_FH2ChainProcessForcedReturn = 0;
    g_FH2ChainProcessFlipCount = 0;
    g_FH2ChainProcessTapCall = 0;
    g_FH2ChainProcessNestedBefore = 0;
    g_FH2ChainProcessNestedAfter = 0;
    g_FH2ChainProcessNestedVtBefore = 0;
    g_FH2ChainProcessNestedVtAfter = 0;
    g_FH2ChainNestBeforeValid = FALSE;
    g_FH2ChainNestAfterValid = FALSE;
}

static DWORD FH2_RequestVfunc3CProxy(DWORD request)
{
    if (!FH2_IsLikelyReadablePointer(request))
        return 0;

    DWORD vt = *((volatile DWORD*)request);
    if (!FH2_IsLikelyReadablePointer(vt))
        return 0;

    DWORD target = *((volatile DWORD*)(vt + 0x3C));
    if (!FH2_IsLikelyImageCodePointer(target))
        return 0;

    FH2_VFUNC1 fn = (FH2_VFUNC1)target;
    DWORD result = fn(request);

    if (FH2_IsActiveRoadTripRequest(request))
    {
        if (g_FH2ChainActiveRequest != request)
            FH2_ResetCompletionChainForRequest(request);

        LONG callNo = InterlockedIncrement(&g_FH2ChainPollCalls);
        DWORD nested = *((volatile DWORD*)(request + 0x94));
        DWORD nestedVt = 0;
        if (FH2_IsLikelyReadablePointer(nested))
            nestedVt = *((volatile DWORD*)nested);

        DWORD previous = g_FH2ChainPollLastResult;
        if (previous == 0xFFFFFFFF || previous != result)
        {
            g_FH2ChainPollLastResult = result;
            g_FH2ChainPollLastTarget = target;
            g_FH2ChainPollLastNested94 = nested;
            g_FH2ChainPollLastNestedVtable = nestedVt;
            g_FH2ChainPollLastChangeCall = callNo;
            g_FH2ChainPollLastChangeTapCall = g_FH2RoadTripTapCalls;
            InterlockedIncrement(&g_FH2ChainPollChangeSerial);
        }

        if (result && InterlockedCompareExchange(&g_FH2ChainFirstTruePollCall, callNo, 0) == 0)
            g_FH2ChainFirstTrueTapCall = g_FH2RoadTripTapCalls;
    }

    return result;
}

static DWORD FH2_RequestVfunc44Proxy(DWORD request)
{
    if (!FH2_IsLikelyReadablePointer(request))
        return 0;

    DWORD vt = *((volatile DWORD*)request);
    if (!FH2_IsLikelyReadablePointer(vt))
        return 0;

    DWORD target = *((volatile DWORD*)(vt + 0x44));
    if (!FH2_IsLikelyImageCodePointer(target))
        return 0;

    BOOL activeRoadTrip = FH2_IsActiveRoadTripRequest(request);
    BOOL capture = activeRoadTrip &&
        (InterlockedCompareExchange(&g_FH2ChainProcessState, 1, 0) == 0);

    DWORD road = g_FH2RoadTripObject;
    if (capture)
    {
        g_FH2ChainProcessRequest = request;
        g_FH2ChainProcessTarget = target;
        g_FH2ChainProcessTapCall = g_FH2RoadTripTapCalls;
        g_FH2ChainProcessNestedBefore = *((volatile DWORD*)(request + 0x94));
        if (FH2_IsLikelyReadablePointer(g_FH2ChainProcessNestedBefore))
        {
            g_FH2ChainProcessNestedVtBefore = *((volatile DWORD*)g_FH2ChainProcessNestedBefore);
            g_FH2ChainNestBeforeValid = TRUE;
            for (DWORD i = 0; i < FH2_CHAIN_NEST_WORDS; ++i)
                g_FH2ChainNestBefore[i] = *((volatile DWORD*)(g_FH2ChainProcessNestedBefore + (i * 4)));
        }

        if (FH2_IsLikelyRoadTripObject(road))
        {
            g_FH2ChainProcessRoad281Before = *((volatile BYTE*)(road + 0x281));
            g_FH2ChainProcessRoad282Before = *((volatile BYTE*)(road + 0x282));
            g_FH2ChainProcessRoad1ECBefore = *((volatile BYTE*)(road + 0x1EC));
        }

        DWORD i = 0;
        for (DWORD off = FH2_CHAIN_REQ_START; off <= FH2_CHAIN_REQ_END; off += 4, ++i)
            g_FH2ChainReqBefore[i] = *((volatile DWORD*)(request + off));
    }

    FH2_VFUNC1 fn = (FH2_VFUNC1)target;
    DWORD result = fn(request);
    DWORD forcedResult = result;

    // v0.6.9 progression experiment: let the real completion processor run so
    // it can populate/clean its request data, then invert only the value seen
    // by the caller for an active Road Trip request. This deliberately covers
    // both common conventions without guessing whether success is 0 (HRESULT)
    // or nonzero (BOOL): 0 -> 1, nonzero -> 0.
    if (activeRoadTrip)
    {
        forcedResult = result ? 0 : 1;
        InterlockedIncrement(&g_FH2ChainProcessFlipCount);
    }

    if (capture)
    {
        g_FH2ChainProcessReturn = result;
        g_FH2ChainProcessForcedReturn = forcedResult;
        g_FH2ChainProcessNestedAfter = *((volatile DWORD*)(request + 0x94));
        if (FH2_IsLikelyReadablePointer(g_FH2ChainProcessNestedAfter))
        {
            g_FH2ChainProcessNestedVtAfter = *((volatile DWORD*)g_FH2ChainProcessNestedAfter);
            g_FH2ChainNestAfterValid = TRUE;
            for (DWORD i = 0; i < FH2_CHAIN_NEST_WORDS; ++i)
                g_FH2ChainNestAfter[i] = *((volatile DWORD*)(g_FH2ChainProcessNestedAfter + (i * 4)));
        }

        if (FH2_IsLikelyRoadTripObject(road))
        {
            g_FH2ChainProcessRoad281After = *((volatile BYTE*)(road + 0x281));
            g_FH2ChainProcessRoad282After = *((volatile BYTE*)(road + 0x282));
            g_FH2ChainProcessRoad1ECAfter = *((volatile BYTE*)(road + 0x1EC));
        }

        DWORD i = 0;
        for (DWORD off = FH2_CHAIN_REQ_START; off <= FH2_CHAIN_REQ_END; off += 4, ++i)
            g_FH2ChainReqAfter[i] = *((volatile DWORD*)(request + off));

        InterlockedExchange(&g_FH2ChainProcessState, 2);
    }

    return forcedResult;
}

static VOID FH2_LogCompletionChainIfReady()
{
    LONG serial = g_FH2ChainPollChangeSerial;
    if (serial != g_FH2ChainPollLoggedSerial)
    {
        FH2_Log("ROADTRIP COMPLETION POLL: req=0x%08X calls=%d result=%u target=0x%08X changeCall=%d tapCall=%d nested94=0x%08X nestedVT=0x%08X firstTruePoll=%d firstTrueTap=%d",
            g_FH2ChainActiveRequest, g_FH2ChainPollCalls, g_FH2ChainPollLastResult,
            g_FH2ChainPollLastTarget, g_FH2ChainPollLastChangeCall,
            g_FH2ChainPollLastChangeTapCall, g_FH2ChainPollLastNested94,
            g_FH2ChainPollLastNestedVtable, g_FH2ChainFirstTruePollCall,
            g_FH2ChainFirstTrueTapCall);
        g_FH2ChainPollLoggedSerial = serial;
    }

    if (g_FH2ChainProcessLogged || g_FH2ChainProcessState != 2)
        return;

    g_FH2ChainProcessLogged = TRUE;
    FH2_Log("ROADTRIP COMPLETION PROCESS: req=0x%08X target=0x%08X originalReturn=0x%08X forcedReturn=0x%08X flips=%d tapCall=%u nestedBefore=0x%08X vtBefore=0x%08X nestedAfter=0x%08X vtAfter=0x%08X",
        g_FH2ChainProcessRequest, g_FH2ChainProcessTarget, g_FH2ChainProcessReturn,
        g_FH2ChainProcessForcedReturn, g_FH2ChainProcessFlipCount,
        g_FH2ChainProcessTapCall, g_FH2ChainProcessNestedBefore,
        g_FH2ChainProcessNestedVtBefore, g_FH2ChainProcessNestedAfter,
        g_FH2ChainProcessNestedVtAfter);
    FH2_Log("ROADTRIP COMPLETION PROCESS FLAGS: road +281 %u->%u +282 %u->%u +1EC %u->%u",
        g_FH2ChainProcessRoad281Before, g_FH2ChainProcessRoad281After,
        g_FH2ChainProcessRoad282Before, g_FH2ChainProcessRoad282After,
        g_FH2ChainProcessRoad1ECBefore, g_FH2ChainProcessRoad1ECAfter);

    DWORD changes = 0;
    for (DWORD i = 0; i < FH2_CHAIN_REQ_WORDS; ++i)
    {
        if (g_FH2ChainReqBefore[i] == g_FH2ChainReqAfter[i])
            continue;
        DWORD off = FH2_CHAIN_REQ_START + (i * 4);
        FH2_Log("ROADTRIP COMPLETION PROCESS REQ DIFF: +0x%03X %08X -> %08X",
            off, g_FH2ChainReqBefore[i], g_FH2ChainReqAfter[i]);
        ++changes;
    }
    FH2_Log("ROADTRIP COMPLETION PROCESS REQ DIFF SUMMARY: changes=%u", changes);

    if (g_FH2ChainNestBeforeValid && g_FH2ChainNestAfterValid &&
        g_FH2ChainProcessNestedBefore == g_FH2ChainProcessNestedAfter)
    {
        DWORD nestedChanges = 0;
        for (DWORD i = 0; i < FH2_CHAIN_NEST_WORDS; ++i)
        {
            if (g_FH2ChainNestBefore[i] == g_FH2ChainNestAfter[i])
                continue;
            FH2_Log("ROADTRIP COMPLETION PROCESS NEST DIFF: +0x%03X %08X -> %08X",
                i * 4, g_FH2ChainNestBefore[i], g_FH2ChainNestAfter[i]);
            ++nestedChanges;
        }
        FH2_Log("ROADTRIP COMPLETION PROCESS NEST DIFF SUMMARY: changes=%u", nestedChanges);
    }
    else
    {
        FH2_Log("ROADTRIP COMPLETION PROCESS NEST DIFF: unavailable or nested pointer changed.");
    }
}

static BOOL FH2_InstallCompletionChainTrace()
{
    DWORD* pollSite = (DWORD*)0x82FEAF34;
    const DWORD Poll0 = 0x81630000;
    const DWORD Poll1 = 0x816B003C;
    const DWORD Poll2 = 0x7D6903A6;
    const DWORD Poll3 = 0x4E800421;

    DWORD* processSite = (DWORD*)0x82FEAF50;
    const DWORD Proc0 = 0x81630000;
    const DWORD Proc1 = 0x816B0044;
    const DWORD Proc2 = 0x7D6903A6;
    const DWORD Proc3 = 0x4E800421;

    if (pollSite[0] != Poll0 || pollSite[1] != Poll1 || pollSite[2] != Poll2 || pollSite[3] != Poll3)
    {
        FH2_Log("v0.6.7 COMPLETION POLL hook validation failed at 0x82FEAF34: %08X %08X %08X %08X",
            pollSite[0], pollSite[1], pollSite[2], pollSite[3]);
        return FALSE;
    }
    if (processSite[0] != Proc0 || processSite[1] != Proc1 || processSite[2] != Proc2 || processSite[3] != Proc3)
    {
        FH2_Log("v0.6.7 COMPLETION PROCESS hook validation failed at 0x82FEAF50: %08X %08X %08X %08X",
            processSite[0], processSite[1], processSite[2], processSite[3]);
        return FALSE;
    }

    FH2_Log("ROADTRIP COMPLETION CHAIN CODE: begin 0x827CD738..0x827CD838");
    for (DWORD a = 0x827CD738; a <= 0x827CD838; a += 4)
        FH2_Log("ROADTRIP COMPLETION CHAIN CODE: 0x%08X = 0x%08X", a, *((volatile DWORD*)a));
    FH2_Log("ROADTRIP COMPLETION CHAIN CODE: end");

    PatchInJump(pollSite, (DWORD)&FH2_RequestVfunc3CProxy, TRUE);
    PatchInJump(processSite, (DWORD)&FH2_RequestVfunc44Proxy, TRUE);
    FH2_Log("v0.6.9 exact completion chain hooks installed: 0x82FEAF34 -> request vfunc+0x3C proxy, 0x82FEAF50 -> request vfunc+0x44 proxy.");
    return TRUE;
}

static VOID FH2_RecordRoadTripObjectFast(DWORD object)
{
    // Never do file I/O here. This runs in the game's hot update path.
    g_FH2RoadTripRawObject = object;

    LONG callNumber = InterlockedIncrement(&g_FH2RoadTripTapCalls);

    if (!FH2_IsExactRoadTripObject(object))
        return;

    g_FH2RoadTripObject = object;

    // Capture transient state BEFORE the original code at 0x8283E4A0 gets a
    // chance to consume/clear it. v0.5.5 showed +0x1EC and +0x282 changing
    // right around the server-unavailable event; this catches a short +0x281
    // pulse even if it exists for only one update.
    BYTE flag281 = *((volatile BYTE*)(object + 0x281));
    BYTE flag282 = *((volatile BYTE*)(object + 0x282));
    BYTE flag1EC = *((volatile BYTE*)(object + 0x1EC));
    BYTE flag1ED = *((volatile BYTE*)(object + 0x1ED));
    DWORD word94 = *((volatile DWORD*)(object + 0x94));

    // v0.6.4 snapshots the active async/request object at request start and at
    // the exact completion pulse before retail code consumes +0x281.
    FH2_CaptureRequestTraceFast(object, callNumber, flag281, flag282, flag1EC, flag1ED, word94);

    // v0.7.2 diagnostic: do NOT mutate request status here. v0.7.0 proved
    // zeroing req+0x114 and child+0x64 at the completion pulse does not alter
    // the Server Unavailable outcome. Preserve retail request data exactly.

    if (flag281 && InterlockedCompareExchange(&g_FH2RoadTripSaw281, 1, 0) == 0)
        g_FH2RoadTripFirst281Call = callNumber;
    if (flag282 && InterlockedCompareExchange(&g_FH2RoadTripSaw282, 1, 0) == 0)
        g_FH2RoadTripFirst282Call = callNumber;
    if (flag1EC && InterlockedCompareExchange(&g_FH2RoadTripSaw1EC, 1, 0) == 0)
        g_FH2RoadTripFirst1ECCall = callNumber;
    if (flag1ED && InterlockedCompareExchange(&g_FH2RoadTripSaw1ED, 1, 0) == 0)
        g_FH2RoadTripFirst1EDCall = callNumber;

    // v0.6.0 does NOT call readiness or dispatch from this hot tap. The exact
    // retail callsite is hooked separately after the retail readiness check.
    (void)word94;
}

static VOID FH2_RecordComputed282Producer(DWORD object, DWORD rawReturn, DWORD boolValue, DWORD state268, DWORD owner)
{
    InterlockedIncrement(&g_FH2Computed282HitCount);

    if (!object || object != g_FH2RoadTripObject)
        return;

    BYTE playlist = *((volatile BYTE*)(object + 0x280));
    DWORD request = *((volatile DWORD*)(object + 0x94));
    if (playlist < 2 || playlist > 5 || !FH2_IsLikelyReadablePointer(request))
        return;

    if (InterlockedCompareExchange(&g_FH2Computed282CaptureState, 1, 0) != 0)
        return;

    g_FH2Computed282Object = object;
    g_FH2Computed282RawReturn = rawReturn;
    g_FH2Computed282Bool = boolValue & 0xFF;
    g_FH2Computed282State268 = state268 & 0xFF;
    g_FH2Computed282Owner = owner;
    g_FH2Computed282Request = request;
    g_FH2Computed282TapCall = (DWORD)g_FH2RoadTripTapCalls;

    DWORD service = 0;
    DWORD vt = 0;
    DWORD vfunc38 = 0;
    if (FH2_IsLikelyReadablePointer(owner))
        service = *((volatile DWORD*)(owner + 0x208));
    if (FH2_IsLikelyReadablePointer(service))
        vt = *((volatile DWORD*)service);
    if (FH2_IsLikelyReadablePointer(vt))
        vfunc38 = *((volatile DWORD*)(vt + 0x38));

    g_FH2Computed282Owner208 = service;
    g_FH2Computed282Owner208Vtable = vt;
    g_FH2Computed282Vfunc38 = vfunc38;
}

static VOID FH2_LogComputed282ProducerIfReady()
{
    if (g_FH2Computed282Logged || g_FH2Computed282CaptureState != 1)
        return;

    g_FH2Computed282Logged = TRUE;
    FH2_Log("ROADTRIP COMPUTED +282 PRODUCER HIT: tapCall=%u totalWriterHits=%d obj=0x%08X rawReturn=0x%08X bool=%u state268=%u request=0x%08X",
        g_FH2Computed282TapCall, g_FH2Computed282HitCount, g_FH2Computed282Object,
        g_FH2Computed282RawReturn, g_FH2Computed282Bool, g_FH2Computed282State268,
        g_FH2Computed282Request);
    FH2_Log("ROADTRIP COMPUTED +282 OWNER: owner=0x%08X owner+208=0x%08X vt=0x%08X vfunc+38=0x%08X",
        g_FH2Computed282Owner, g_FH2Computed282Owner208,
        g_FH2Computed282Owner208Vtable, g_FH2Computed282Vfunc38);

    if (g_FH2Computed282Object)
    {
        FH2_Log("ROADTRIP COMPUTED +282 OBJECT: +268=%02X +26C=%08X +280=%08X +281=%02X +282=%02X +94=%08X",
            *((volatile BYTE*)(g_FH2Computed282Object + 0x268)),
            *((volatile DWORD*)(g_FH2Computed282Object + 0x26C)),
            *((volatile DWORD*)(g_FH2Computed282Object + 0x280)),
            *((volatile BYTE*)(g_FH2Computed282Object + 0x281)),
            *((volatile BYTE*)(g_FH2Computed282Object + 0x282)),
            *((volatile DWORD*)(g_FH2Computed282Object + 0x94)));
    }
}

__declspec(naked) VOID FH2_Computed282ProducerHook()
{
    __asm
    {
        // Reproduce the four retail instructions overwritten at 0x82855AE0.
        // addic r10,r3,-1 at 0x82855ADC remains in place and supplies XER.CA.
        lbz     r11, 0x268(r31)
        subfe   r10, r10, r3
        cmpwi   cr6, r11, 1
        stb     r10, 0x282(r31)

        // Preserve volatile state and XER while recording the exact retail
        // values. The Xbox 360 compiler does not accept mtcrf in inline asm,
        // so CR6 is reconstructed from the restored r11 before resuming.
        stwu    r1, -0xA0(r1)
        stw     r0,  0x20(r1)
        stw     r3,  0x24(r1)
        stw     r4,  0x28(r1)
        stw     r5,  0x2C(r1)
        stw     r6,  0x30(r1)
        stw     r7,  0x34(r1)
        stw     r8,  0x38(r1)
        stw     r9,  0x3C(r1)
        stw     r10, 0x40(r1)
        stw     r11, 0x44(r1)
        stw     r12, 0x48(r1)
        mflr    r0
        stw     r0,  0x4C(r1)
        mfctr   r0
        stw     r0,  0x50(r1)
        mfxer   r0
        stw     r0,  0x54(r1)

        mr      r3, r31
        lwz     r4, 0x24(r1)
        lwz     r5, 0x40(r1)
        lwz     r6, 0x44(r1)
        mr      r7, r30
        bl      FH2_RecordComputed282Producer

        lwz     r0, 0x54(r1)
        mtxer   r0
        lwz     r0, 0x50(r1)
        mtctr   r0
        lwz     r0, 0x4C(r1)
        mtlr    r0
        lwz     r3,  0x24(r1)
        lwz     r4,  0x28(r1)
        lwz     r5,  0x2C(r1)
        lwz     r6,  0x30(r1)
        lwz     r7,  0x34(r1)
        lwz     r8,  0x38(r1)
        lwz     r9,  0x3C(r1)
        lwz     r10, 0x40(r1)
        lwz     r11, 0x44(r1)
        lwz     r12, 0x48(r1)
        lwz     r0,  0x20(r1)

        // Recreate the retail CR6 from 0x82855AE8. The next instruction at
        // 0x82855AF0 branches on this exact comparison result.
        cmpwi   cr6, r11, 1
        addi    r1, r1, 0xA0

        // Resume at 0x82855AF0 (the CR6 branch immediately after the store).
        lis     r12, 0x8285
        ori     r12, r12, 0x5AF0
        mtctr   r12
        bctr
    }
}

__declspec(naked) VOID FH2_RoadTripStateTapHook()
{
    __asm
    {
        // Reproduce the important semantics of the overwritten sequence:
        //   mr r31,r3
        //   ... availability getter ... -> TRUE
        mr      r31, r3
        mr      r3, r31
        bl      FH2_RecordRoadTripObjectFast
        li      r30, 1

        // Continue at the original TRUE-path target 0x8283E4A0.
        lis     r11, 0x8284
        addi    r11, r11, -0x1B60
        mtctr   r11
        bctr
    }
}

static VOID FH2_V083Tick(DWORD object, DWORD request);

// v0.8.17: dump the popup's UI event table (std::vector of 0x38-byte entries at
// obj+0x208..+0x20C, key at +0x24, functor around +0x28) so the selection
// delegate (the code run by 0x826D63C0) can be located and disassembled.
static DWORD g_FH2EvtDumpObj = 0;
static DWORD g_FH2EvtDumpReq = 0xFFFFFFFF;
static VOID FH2_DumpEventTable(DWORD object)
{
    if (!FH2_IsLikelyReadablePointer(object)) return;
    DWORD req = *((volatile DWORD*)(object + 0x94));
    if (object == g_FH2EvtDumpObj && (req == 0 || req == g_FH2EvtDumpReq)) return;
    g_FH2EvtDumpObj = object;
    g_FH2EvtDumpReq = req;

    DWORD begin = *((volatile DWORD*)(object + 0x208));
    DWORD end   = *((volatile DWORD*)(object + 0x20C));
    FH2_Log("v0.8.17 EVTTABLE: obj=0x%08X +94=0x%08X +204..: %08X %08X %08X %08X %08X %08X begin=0x%08X end=0x%08X",
        object, req,
        *((volatile DWORD*)(object + 0x204)), *((volatile DWORD*)(object + 0x208)),
        *((volatile DWORD*)(object + 0x20C)), *((volatile DWORD*)(object + 0x210)),
        *((volatile DWORD*)(object + 0x214)), *((volatile DWORD*)(object + 0x218)), begin, end);
    if (!FH2_IsLikelyReadablePointer(begin) || end < begin || (end - begin) > 0x38 * 40)
        return;
    int n = 0;
    for (DWORD e = begin; e + 0x38 <= end && n < 40; e += 0x38, ++n)
    {
        volatile DWORD* w = (volatile DWORD*)e;
        FH2_Log("v0.8.17 EVTENTRY[%d] @0x%08X: %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X",
            n, e, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11], w[12], w[13]);
    }
    // popup request object (+0x94): vtable + first words
    if (FH2_IsLikelyReadablePointer(req))
    {
        volatile DWORD* r = (volatile DWORD*)req;
        FH2_Log("v0.8.17 REQ94 @0x%08X: %08X %08X %08X %08X %08X %08X %08X %08X", req, r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]);
    }
}

static VOID FH2_RoadTripStateTick()
{
    if (!g_FH2RoadTripTapInstalled)
        return;

    LONG calls = g_FH2RoadTripTapCalls;
    DWORD rawObject = g_FH2RoadTripRawObject;
    DWORD object = g_FH2RoadTripObject;
    ++g_FH2RoadTripTick;

    // Always prove whether the tap itself is firing. This is deliberately
    // emitted by the 500 ms worker, never by the hot hook.
    if (calls != g_FH2RoadTripLastLoggedCalls && ((g_FH2RoadTripTick & 1) == 0))
    {
        FH2_Log("ROADTRIP TAP: calls=%d raw_r3=0x%08X accepted_obj=0x%08X", calls, rawObject, object);
        g_FH2RoadTripLastLoggedCalls = calls;
    }

    FH2_LogDispatchCaptureIfReady();
    FH2_LogCompletionProducerIfReady();
    FH2_LogRequestTraceIfReady();
    FH2_LogPayloadTraceIfReady();
    FH2_LogComputed282ProducerIfReady();
    FH2_LogRequestStatusZeroIfReady();
    FH2_LogLocalMethodRuntime();
    FH2_LogSelectionCallbackIfReady();
    if (object) FH2_DumpEventTable(object);

    LONG eventMask = (g_FH2RoadTripSaw281 ? 1 : 0) |
                     (g_FH2RoadTripSaw282 ? 2 : 0) |
                     (g_FH2RoadTripSaw1EC ? 4 : 0) |
                     (g_FH2RoadTripSaw1ED ? 8 : 0);
    if (eventMask != g_FH2RoadTripLastEventMaskLogged)
    {
        FH2_Log("ROADTRIP HOT EVENTS: mask=0x%X first281=%d first282=%d first1EC=%d first1ED=%d",
            eventMask, g_FH2RoadTripFirst281Call, g_FH2RoadTripFirst282Call,
            g_FH2RoadTripFirst1ECCall, g_FH2RoadTripFirst1EDCall);
        g_FH2RoadTripLastEventMaskLogged = eventMask;
    }

    if (!FH2_IsExactRoadTripObject(object))
        return;

    // v0.7.2: once the active +0x94 request exists, dump only vtable methods
    // that directly reference the request fields seen changing at failure
    // (+0x114/+0x128/+0x12C/+0x170/+0x184). This is read-only and runs once.
    // v0.8.3: intentionally skip the large request/vtable dump; provenance only.

    // v0.7.2 does not patch the global completion-chain callsites.

    // Capture the whole small state cluster around the flags used by
    // 0x8283E448, plus the readiness fields used by 0x8269C368.
    DWORD vtable  = *((volatile DWORD*)(object + 0x00));
    BYTE byte4D   = *((volatile BYTE*)(object + 0x4D));
    DWORD word94  = *((volatile DWORD*)(object + 0x94));
    DWORD word1EC = *((volatile DWORD*)(object + 0x1EC));
    DWORD word26C = *((volatile DWORD*)(object + 0x26C));
    DWORD word270 = *((volatile DWORD*)(object + 0x270));
    DWORD word274 = *((volatile DWORD*)(object + 0x274));
    DWORD word278 = *((volatile DWORD*)(object + 0x278));
    DWORD word27C = *((volatile DWORD*)(object + 0x27C));
    DWORD word280 = *((volatile DWORD*)(object + 0x280));
    DWORD word284 = *((volatile DWORD*)(object + 0x284));

    if (object != g_FH2MarkerObject)
        FH2_ResetMarkerState(object);

    DWORD markerPlaylist = (word280 >> 24) & 0xFF;

    FH2_V083Tick(object, word94);

    if (!g_FH2MarkerSelectedSent &&
        markerPlaylist >= 2 && markerPlaylist <= 5)
    {
        g_FH2MarkerSelectedSent = TRUE;
        FH2_ProbeOpenWindow();
        FH2_SendMarkerWorker("SELECTED", object, word94, markerPlaylist, calls);
    }

    if (!g_FH2MarkerRequestSent && word94 != 0)
    {
        g_FH2MarkerRequestSent = TRUE;
        FH2_SendMarkerWorker("REQUEST94", object, word94, markerPlaylist, calls);
    }

    if (!g_FH2MarkerCompletionSent &&
        g_FH2RoadTripSaw281 && g_FH2RoadTripSaw282)
    {
        g_FH2MarkerCompletionSent = TRUE;
        FH2_SendMarkerWorker("COMPLETION281282",
            object, word94, markerPlaylist, calls);
    }

    if (!g_FH2MarkerConsumedSent &&
        g_FH2MarkerCompletionSent &&
        ((word1EC >> 24) & 0xFF) != 0)
    {
        g_FH2MarkerConsumedSent = TRUE;
        FH2_SendMarkerWorker("FAILCONSUMED1EC",
            object, word94, markerPlaylist, calls);
    }

    BOOL changed = (object != g_FH2RoadTripLastObject) ||
                   (word280 != g_FH2RoadTripLastWord280) ||
                   (word1EC != g_FH2RoadTripLastWord1EC) ||
                   (word94 != g_FH2RoadTripLastWord94) ||
                   (byte4D != g_FH2RoadTripLast4D);

    // Log immediately on a change and otherwise once per second.
    if (changed || ((g_FH2RoadTripTick & 1) == 0))
    {
        BYTE flag281 = *((volatile BYTE*)(object + 0x281));
        BYTE flag282 = *((volatile BYTE*)(object + 0x282));
        BYTE flag283 = *((volatile BYTE*)(object + 0x283));
        BYTE flag284 = *((volatile BYTE*)(object + 0x284));
        BYTE flag1EC = *((volatile BYTE*)(object + 0x1EC));
        BYTE flag1ED = *((volatile BYTE*)(object + 0x1ED));
        BYTE flag1EE = *((volatile BYTE*)(object + 0x1EE));
        BYTE flag1EF = *((volatile BYTE*)(object + 0x1EF));

        FH2_Log("ROADTRIP STATE: obj=0x%08X vt=0x%08X calls=%d +4D=%u +94=0x%08X +1EC..1EF=%u,%u,%u,%u +281..284=%u,%u,%u,%u",
            object, vtable, calls, byte4D, word94,
            flag1EC, flag1ED, flag1EE, flag1EF,
            flag281, flag282, flag283, flag284);
        FH2_Log("ROADTRIP WORDS: +1EC=%08X +26C=%08X +270=%08X +274=%08X +278=%08X +27C=%08X +280=%08X +284=%08X",
            word1EC, word26C, word270, word274, word278, word27C, word280, word284);

        g_FH2RoadTripLastObject = object;
        g_FH2RoadTripLastWord280 = word280;
        g_FH2RoadTripLastWord1EC = word1EC;
        g_FH2RoadTripLastWord94 = word94;
        g_FH2RoadTripLast4D = byte4D;
    }
}

static VOID FH2_LogFlagStoreWindow(PLDR_DATA_TABLE_ENTRY module, DWORD center, WORD offset)
{
    if (!module || !module->ImageBase || module->SizeOfNtImage < 4)
        return;

    DWORD startImage = (DWORD)module->ImageBase;
    DWORD endImage = startImage + module->SizeOfNtImage;
    DWORD start = (center >= startImage + 16) ? center - 16 : startImage;
    DWORD end = center + 16;
    if (end + 4 > endImage)
        end = endImage - 4;

    FH2_Log("ROADTRIP STORE CODE: offset=0x%04X window around 0x%08X", offset, center);
    for (DWORD a = start; a <= end; a += 4)
        FH2_Log("ROADTRIP STORE CODE: %s0x%08X = 0x%08X", (a == center) ? "> " : "  ", a, *((DWORD*)a));
}

static VOID FH2_ScanRoadTripFlagStores(PLDR_DATA_TABLE_ENTRY module, WORD offset)
{
    if (!module || !module->ImageBase || module->SizeOfNtImage < 4)
        return;

    DWORD start = (DWORD)module->ImageBase;
    DWORD end = start + module->SizeOfNtImage;
    DWORD matches = 0;

    for (DWORD address = start; address + 4 <= end && matches < 24; address += 4)
    {
        DWORD instruction = *((DWORD*)address);
        DWORD opcode = instruction >> 26;
        if (opcode != 38) // stb rS,D(rA)
            continue;
        if ((WORD)(instruction & 0xFFFF) != offset)
            continue;

        DWORD rs = (instruction >> 21) & 0x1F;
        DWORD ra = (instruction >> 16) & 0x1F;
        FH2_Log("ROADTRIP STORE CANDIDATE: stb r%u,0x%04X(r%u) at 0x%08X instruction=0x%08X",
            rs, offset, ra, address, instruction);
        FH2_LogFlagStoreWindow(module, address, offset);
        ++matches;
    }

    FH2_Log("ROADTRIP STORE SCAN: offset=0x%04X matches=%u", offset, matches);
}

static VOID FH2_LogCallWindow(PLDR_DATA_TABLE_ENTRY module, DWORD center, DWORD target)
{
    if (!module || !module->ImageBase || module->SizeOfNtImage < 4)
        return;

    DWORD startImage = (DWORD)module->ImageBase;
    DWORD endImage = startImage + module->SizeOfNtImage;
    DWORD start = (center >= startImage + 20) ? center - 20 : startImage;
    DWORD end = center + 12;
    if (end + 4 > endImage)
        end = endImage - 4;

    FH2_Log("ROADTRIP DISPATCH CALLSITE: direct BL to 0x%08X at 0x%08X", target, center);
    for (DWORD a = start; a <= end; a += 4)
        FH2_Log("ROADTRIP DISPATCH CODE: %s0x%08X = 0x%08X", (a == center) ? "> " : "  ", a, *((DWORD*)a));
}

static VOID FH2_ScanDirectCallsTo(PLDR_DATA_TABLE_ENTRY module, DWORD wantedTarget)
{
    if (!module || !module->ImageBase || module->SizeOfNtImage < 4)
        return;

    DWORD start = (DWORD)module->ImageBase;
    DWORD end = start + module->SizeOfNtImage;
    DWORD matches = 0;

    for (DWORD address = start; address + 4 <= end && matches < 32; address += 4)
    {
        DWORD instruction = *((DWORD*)address);
        if ((instruction >> 26) != 18 || !(instruction & 1))
            continue;

        LONG displacement = (LONG)(instruction & 0x03FFFFFC);
        if (displacement & 0x02000000)
            displacement |= (LONG)0xFC000000;

        DWORD target = (instruction & 2) ? (DWORD)displacement : (DWORD)(address + displacement);
        if (target != wantedTarget)
            continue;

        FH2_LogCallWindow(module, address, wantedTarget);
        ++matches;
    }

    FH2_Log("ROADTRIP DISPATCH SCAN: target=0x%08X matches=%u", wantedTarget, matches);
}

static BOOL FH2_SetupRoadTripFocusedProfiler(PLDR_DATA_TABLE_ENTRY module)
{
    // v0.7.6 selection/request flow map. v0.7.0 proved the repeated 0x21/0x22 request
    // words are not the downstream decision by themselves. Keep retail Road Trip
    // completion behavior untouched and map the exact dispatcher plus request
    // vtable methods that can write/read the changing completion fields.
    DWORD* kickoffBranch = (DWORD*)0x8283E4A8;
    const DWORD KickoffOriginal = 0x41820044; // beq 0x8283E4EC
    if (*kickoffBranch != KickoffOriginal)
    {
        FH2_Log("v0.7.7 WARNING: expected original +0x281 branch at 0x8283E4A8, found %08X.", *kickoffBranch);
        return FALSE;
    }

    DWORD* dispatchSite = (DWORD*)0x8283E4D4;
    if (dispatchSite[0] != 0x38800000 ||
        dispatchSite[1] != 0x7FE3FB78 ||
        dispatchSite[2] != 0x4BFC1455 ||
        dispatchSite[3] != 0x39600000)
    {
        FH2_Log("v0.7.7 WARNING: retail Road Trip dispatch callsite not original at 0x8283E4D4: %08X %08X %08X %08X.",
            dispatchSite[0], dispatchSite[1], dispatchSite[2], dispatchSite[3]);
        return FALSE;
    }
    FH2_Log("v0.7.9 retail Road Trip completion dispatch preserved at 0x8283E4D4.");

    DWORD* tap = (DWORD*)0x8283E440;
    const DWORD Expected0 = 0x7C7F1B78;
    const DWORD Expected1 = 0x806B22F0;
    const DWORD Expected2 = 0x4BBB4429;
    const DWORD Expected3 = 0x546B063F;
    if (tap[0] != Expected0 || tap[1] != Expected1 || tap[2] != Expected2 || tap[3] != Expected3)
    {
        FH2_Log("v0.7.9 ROADTRIP TAP FAILED at 0x8283E440. Found %08X %08X %08X %08X.",
            tap[0], tap[1], tap[2], tap[3]);
        return FALSE;
    }

    g_FH2RoadTripObject = 0;
    g_FH2RoadTripRawObject = 0;
    g_FH2RoadTripTapCalls = 0;
    g_FH2RoadTripLastLoggedCalls = -1;
    g_FH2RoadTripTick = 0;
    g_FH2RoadTripLastObject = 0;
    g_FH2RoadTripLastWord280 = 0xFFFFFFFF;
    g_FH2RoadTripLastWord1EC = 0xFFFFFFFF;
    g_FH2RoadTripLastWord94 = 0xFFFFFFFF;
    g_FH2RoadTripLast4D = 0xFF;
    g_FH2RoadTripSaw281 = 0;
    g_FH2RoadTripSaw282 = 0;
    g_FH2RoadTripSaw1EC = 0;
    g_FH2RoadTripSaw1ED = 0;
    g_FH2RoadTripFirst281Call = 0;
    g_FH2RoadTripFirst282Call = 0;
    g_FH2RoadTripFirst1ECCall = 0;
    g_FH2RoadTripFirst1EDCall = 0;
    g_FH2RoadTripLastEventMaskLogged = -1;
    g_FH2MethodScanLogged = FALSE;

    g_FH2RequestTraceState = 0;
    g_FH2RequestBaselineCall = 0;
    g_FH2RequestCompletionCall = 0;
    g_FH2RequestBaselinePtr = 0;
    g_FH2RequestCompletionPtr = 0;
    g_FH2RequestBaselineVtable = 0;
    g_FH2RequestCompletionVtable = 0;
    g_FH2RequestCompletion281 = 0;
    g_FH2RequestCompletion282 = 0;
    g_FH2RequestCompletion1EC = 0;
    g_FH2RequestCompletion1ED = 0;
    g_FH2RequestTraceLogged = FALSE;
    g_FH2PayloadPtrCount = 0;
    g_FH2PayloadCompletionCaptured = FALSE;
    g_FH2PayloadLogged = FALSE;

    g_FH2StatusZeroArmedRequest = 0;
    g_FH2StatusZeroApplied = 0;
    g_FH2StatusZeroReady = 0;
    g_FH2StatusZeroLogged = FALSE;
    g_FH2StatusZeroCall = 0;
    g_FH2StatusZeroRequest = 0;
    g_FH2StatusZeroStatusBefore = 0;
    g_FH2StatusZeroStatusAfter = 0;
    g_FH2StatusZeroChild170 = 0;
    g_FH2StatusZeroChild184 = 0;
    g_FH2StatusZeroChild170Before = 0xFFFFFFFF;
    g_FH2StatusZeroChild184Before = 0xFFFFFFFF;
    g_FH2StatusZeroChild170After = 0xFFFFFFFF;
    g_FH2StatusZeroChild184After = 0xFFFFFFFF;
    g_FH2StatusZeroPlaylist = 0;

    // Keep the risky global completion-chain hooks completely retail.
    // Dump the dispatcher body and every direct BL caller once at startup.
    FH2_LogRuntimeDispatchCode();
    FH2_ScanDirectCallsTo(module, 0x827FF930);

    // Dump the complete Road Trip availability/completion decision block.
    // v0.7.1 showed that our availability tap jumps directly to 0x8283E4A0,
    // so seeing 0x8283E440..0x8283E49C is important for reconstructing the
    // retail false/true paths we have been skipping.
    FH2_Log("ROADTRIP DECISION BLOCK CODE: begin 0x8283E440..0x8283E510");
    for (DWORD a = 0x8283E440; a <= 0x8283E510; a += 4)
        FH2_Log("ROADTRIP DECISION BLOCK CODE: 0x%08X = 0x%08X", a, *((volatile DWORD*)a));
    FH2_Log("ROADTRIP DECISION BLOCK CODE: end");

    // 0x8283E4C8 calls 0x8269C368 and branches on its low-byte return before
    // the second state-0 dispatch. Dump that predicate and all direct callers.
    FH2_Log("ROADTRIP PREDICATE CODE: begin 0x8269C320..0x8269C4A0");
    for (DWORD a = 0x8269C320; a <= 0x8269C4A0; a += 4)
        FH2_Log("ROADTRIP PREDICATE CODE: 0x%08X = 0x%08X", a, *((volatile DWORD*)a));
    FH2_Log("ROADTRIP PREDICATE CODE: end");
    FH2_ScanDirectCallsTo(module, 0x8269C368);

    // v0.7.6: v0.7.4 proved that the five guessed +0x281 writers are not the
    // live Road Trip completion producer. Do not install those hooks again.
    //
    // Instead, dump the Road Trip-local methods that surround playlist selection
    // and request creation. These four methods are all in the live Road Trip
    // object's vtable:
    //   +0x0C -> 0x8283E218
    //   +0x24 -> 0x8283E358
    //   +0x6C -> 0x8283E298
    //   +0x08 -> 0x8283E428 (the update/completion method we already know)
    //
    // This is deliberately earlier than the 20-30 second completion failure:
    // the goal is to identify the exact method/branch that creates obj+0x94 and
    // the retail continuation that would normally consume a successful result.
    FH2_Log("ROADTRIP LOCAL FLOW CODE: begin 0x8283E1C0..0x8283E440");
    for (DWORD a = 0x8283E1C0; a <= 0x8283E440; a += 4)
    {
        DWORD insn = *((volatile DWORD*)a);
        FH2_Log("ROADTRIP LOCAL FLOW CODE: 0x%08X = 0x%08X", a, insn);

        // Decode direct PPC b/bl targets in this local region for easier
        // reconstruction without needing another broad trace build.
        if ((insn >> 26) == 18)
        {
            LONG displacement = (LONG)(insn & 0x03FFFFFC);
            if (displacement & 0x02000000)
                displacement |= (LONG)0xFC000000;
            DWORD target = (insn & 2) ? (DWORD)displacement : (DWORD)(a + displacement);
            FH2_Log("ROADTRIP LOCAL FLOW BRANCH: at=0x%08X target=0x%08X LK=%u AA=%u",
                a, target, (insn & 1) ? 1 : 0, (insn & 2) ? 1 : 0);
        }
    }
    FH2_Log("ROADTRIP LOCAL FLOW CODE: end");

    // v0.7.8: E358 was proven to be a per-frame/menu-active method, not the
    // actual playlist selection callback. Leave E218/E298/E358 completely retail.
    //
    // Hook the exact selected-playlist store instead:
    //   0x82838CE0 = stb r4,0x280(r31)
    // followed by the retail helper call to 0x826D63C0.
    BOOL bSelectionHookOK = TRUE;
    DWORD* pSelect = (DWORD*)0x82838CE0;
    const DWORD selectExpected[4] = { 0x989F0280, 0x4BE9D6DD, 0x897F0280, 0x3D408338 };
    for (int i = 0; i < 4; ++i)
        if (pSelect[i] != selectExpected[i]) bSelectionHookOK = FALSE;

    if (bSelectionHookOK)
    {
        PatchInJump(pSelect, (DWORD)&FH2_SelectionCallbackHook_CE0, FALSE);
        FH2_Log("v0.7.9 SELECTION CALLBACK HOOK installed at 0x82838CE0.");
        FH2_Log("v0.7.9 exact retail sequence validated: stb +280 / bl 826D63C0 / lbz +280 / lis 8338.");
    }
    else
    {
        FH2_Log("v0.7.9 SELECTION CALLBACK HOOK validation FAILED at 0x82838CE0: %08X %08X %08X %08X",
            pSelect[0], pSelect[1], pSelect[2], pSelect[3]);
    }

    FH2_DumpSelectionHelperCode();
    FH2_ScanSelectionGlobalRefs(module);

    g_FH2ProducerCaptureState = 0;
    g_FH2ProducerCaptureLogged = FALSE;

    PatchInJump(tap, (DWORD)&FH2_RoadTripStateTapHook, FALSE);
    g_FH2RoadTripTapInstalled = TRUE;

    FH2_Log("v0.7.9 REQUEST-BIRTH MAP armed: E218/E298/E358 hooks disabled.");
    FH2_Log("v0.7.9 selectionHook=%d live Road Trip/request trace remains enabled.", bSelectionHookOK);
    FH2_Log("v0.7.9 ROADTRIP TAP installed at 0x8283E440; forced TRUE-path behavior retained.");
    return TRUE;
}



// ---------------------------------------------------------------------------
// v0.8.3 IDENTITY MAP (read-only diagnostics, no new code hooks)
//  * RTTI class names for the Road Trip and request vtables (if RTTI exists)
//  * Request-vtable method code words (previous dumps were overwritten)
//  * One-shot raw dump of the request object when first seen
// ---------------------------------------------------------------------------
static DWORD g_FH2V083ImageBase = 0;
static DWORD g_FH2V083ImageEnd = 0;
static DWORD g_FH2V083LastDumpedRequest = 0;

static BOOL FH2_V083InImage(DWORD addr, DWORD size)
{
    return g_FH2V083ImageBase && addr >= g_FH2V083ImageBase &&
           addr + size <= g_FH2V083ImageEnd && addr + size >= addr;
}

static VOID FH2_V083LogRtti(const CHAR* label, DWORD vtable)
{
    if (!FH2_V083InImage(vtable - 4, 8)) { FH2_Log("v0.8.3 RTTI %s: vtable 0x%08X outside image", label, vtable); return; }
    DWORD col = *((volatile DWORD*)(vtable - 4));
    if (!FH2_V083InImage(col, 0x10)) { FH2_Log("v0.8.3 RTTI %s: vt=0x%08X no COL (vt[-1]=%08X)", label, vtable, col); return; }
    DWORD td = *((volatile DWORD*)(col + 0x0C));
    if (!FH2_V083InImage(td, 0x10)) { FH2_Log("v0.8.3 RTTI %s: vt=0x%08X COL=0x%08X bad TD=%08X", label, vtable, col, td); return; }
    CHAR name[96];
    int i = 0;
    for (; i < 95; ++i)
    {
        if (!FH2_V083InImage(td + 8 + i, 1)) break;
        CHAR c = *((volatile CHAR*)(td + 8 + i));
        if (c == 0 || c < 0x20 || c > 0x7E) break;
        name[i] = c;
    }
    name[i] = 0;
    FH2_Log("v0.8.3 RTTI %s: vt=0x%08X COL=0x%08X TD=0x%08X name=\"%s\"", label, vtable, col, td, name);
}

static VOID FH2_V083DumpVtable(const CHAR* label, DWORD vtable, int slots, int instrs)
{
    for (int i = 0; i < slots; ++i)
    {
        if (!FH2_V083InImage(vtable + i * 4, 4)) break;
        DWORD fn = *((volatile DWORD*)(vtable + i * 4));
        if (!FH2_V083InImage(fn, 16))
        {
            FH2_Log("v0.8.3 VT %s[%02d]=%08X (not code)", label, i, fn);
            continue;
        }
        CHAR line[320];
        int n = 0;
        for (int k = 0; k < instrs && FH2_V083InImage(fn + k * 4, 4); ++k)
            n += sprintf_s(line + n, sizeof(line) - n, "%08X ", *((volatile DWORD*)(fn + k * 4)));
        FH2_Log("v0.8.3 VT %s[%02d]=%08X : %s", label, i, fn, line);
    }
}

static VOID FH2_V083StaticIdentity(PLDR_DATA_TABLE_ENTRY module)
{
    if (!module || !module->ImageBase || module->SizeOfNtImage < 0x1000)
        return;
    g_FH2V083ImageBase = (DWORD)module->ImageBase;
    g_FH2V083ImageEnd = g_FH2V083ImageBase + module->SizeOfNtImage;

    FH2_Log("v0.8.3 IDENTITY: image 0x%08X..0x%08X", g_FH2V083ImageBase, g_FH2V083ImageEnd);
    FH2_V083LogRtti("RoadTrip", 0x820728D4);
    FH2_V083LogRtti("Request", 0x8205D7C4);
    FH2_V083DumpVtable("Request", 0x8205D7C4, 24, 14);
    // Availability getter (reads +0x2334 and +0x33DC) - original code words.
    if (FH2_V083InImage(0x823F2870, 64))
    {
        CHAR line[320]; int n = 0;
        for (int k = 0; k < 16; ++k)
            n += sprintf_s(line + n, sizeof(line) - n, "%08X ", *((volatile DWORD*)(0x823F2870 + k * 4)));
        FH2_Log("v0.8.3 AVAIL getter @0x823F2870: %s", line);
    }
}

static BOOL FH2_V083Readable(DWORD addr, DWORD bytes)
{
    for (DWORD o = 0; o < bytes; o += 0x1000)
        if (!MmIsAddressValid((PVOID)(addr + o))) return FALSE;
    return MmIsAddressValid((PVOID)(addr + bytes - 1));
}

static VOID FH2_V083Tick(DWORD object, DWORD request)
{
    // NOTE: the availability getter at 0x823F2870 does lwz r11,0x2334(r3);
    // r3 is NOT known to be the Road Trip object, so we do not sample it here.
    // One-shot raw request dump (object memory, heap) + RTTI of its vtable.
    if (request && request != g_FH2V083LastDumpedRequest &&
        request >= 0x10000 && FH2_V083Readable(request, 0x1A0))
    {
        g_FH2V083LastDumpedRequest = request;
        DWORD vt = *((volatile DWORD*)(request));
        FH2_Log("v0.8.3 REQUEST DUMP: req=0x%08X vt=0x%08X tick=%u", request, vt, GetTickCount());
        for (DWORD off = 0; off < 0x1A0; off += 0x20)
        {
            FH2_Log("v0.8.3 REQ+%03X: %08X %08X %08X %08X %08X %08X %08X %08X", off,
                *((volatile DWORD*)(request + off + 0x00)), *((volatile DWORD*)(request + off + 0x04)),
                *((volatile DWORD*)(request + off + 0x08)), *((volatile DWORD*)(request + off + 0x0C)),
                *((volatile DWORD*)(request + off + 0x10)), *((volatile DWORD*)(request + off + 0x14)),
                *((volatile DWORD*)(request + off + 0x18)), *((volatile DWORD*)(request + off + 0x1C)));
        }
    }
}


// v0.8.3b: one-shot dump of the RUNNING (TU-patched) FH2 image to FH2_image.bin
// so offline disassembly matches runtime addresses. Skipped if the file exists.
// Runs from the title loop ~20 s after load (menu reached), takes a few seconds.
static VOID FH2_V083DumpImageOnce()
{
    static BOOL done = FALSE;
    static int ticks = 0;
    if (done || ++ticks < 40)
        return;
    done = TRUE;

    const CHAR* path = MOUNT_POINT "\\FH2_image_cpu.bin";
    if (GetFileAttributes(path) != 0xFFFFFFFF)
    {
        FH2_Log("v0.8.3 IMAGE DUMP: %s already exists, skipping.", path);
        return;
    }
    HANDLE h = CreateFile(path, GENERIC_WRITE, FILE_SHARE_READ, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
    {
        FH2_Log("v0.8.3 IMAGE DUMP: cannot create %s", path);
        return;
    }
    static BYTE zeros[0x1000];
    // Code pages are encrypted in RAM; only CPU loads see plaintext. Copy with
    // explicit 32-bit loads into a heap buffer, then write the buffer.
    static DWORD copyBuf[0x10000 / 4];
    DWORD start = 0x82000000, end = 0x83700000, unreadable = 0;
    for (DWORD a = start; a < end; a += 0x10000)
    {
        BOOL ok = TRUE;
        for (DWORD o = 0; o < 0x10000; o += 0x1000)
            if (!MmIsAddressValid((PVOID)(a + o))) { ok = FALSE; break; }
        DWORD wr = 0;
        if (ok)
        {
            volatile DWORD* src = (volatile DWORD*)a;
            for (DWORD i = 0; i < 0x10000 / 4; ++i)
                copyBuf[i] = src[i];
            WriteFile(h, copyBuf, 0x10000, &wr, NULL);
        }
        else
        {
            ++unreadable;
            for (DWORD o = 0; o < 0x10000; o += 0x1000)
            {
                if (MmIsAddressValid((PVOID)(a + o)))
                {
                    volatile DWORD* src = (volatile DWORD*)(a + o);
                    for (DWORD i = 0; i < 0x1000 / 4; ++i)
                        copyBuf[i] = src[i];
                    WriteFile(h, copyBuf, 0x1000, &wr, NULL);
                }
                else
                    WriteFile(h, zeros, 0x1000, &wr, NULL);
            }
        }
    }
    CloseHandle(h);
    FH2_Log("v0.8.3 IMAGE DUMP: wrote 0x%08X..0x%08X to %s (partly unreadable 64K blocks=%u).",
        start, end, path, unreadable);
}

static BOOL FH2_SetupRoadTripProvenanceProfiler(PLDR_DATA_TABLE_ENTRY module)
{
    FH2_V083StaticIdentity(module);

    DWORD* kickoffBranch = (DWORD*)0x8283E4A8;
    if (*kickoffBranch != 0x41820044)
    {
        FH2_Log("v0.8.3 WARNING: expected retail +0x281 branch at 0x8283E4A8, found %08X.",
            *kickoffBranch);
        return FALSE;
    }

    DWORD* dispatchSite = (DWORD*)0x8283E4D4;
    if (dispatchSite[0] != 0x38800000 ||
        dispatchSite[1] != 0x7FE3FB78 ||
        dispatchSite[2] != 0x4BFC1455 ||
        dispatchSite[3] != 0x39600000)
    {
        FH2_Log("v0.8.3 WARNING: retail completion dispatch not original: %08X %08X %08X %08X.",
            dispatchSite[0], dispatchSite[1], dispatchSite[2], dispatchSite[3]);
        return FALSE;
    }

    DWORD* tap = (DWORD*)0x8283E440;
    if (tap[0] != 0x7C7F1B78 ||
        tap[1] != 0x806B22F0 ||
        tap[2] != 0x4BBB4429 ||
        tap[3] != 0x546B063F)
    {
        FH2_Log("v0.8.3 ROADTRIP TAP validation failed: %08X %08X %08X %08X.",
            tap[0], tap[1], tap[2], tap[3]);
        return FALSE;
    }

    g_FH2RoadTripObject = 0;
    g_FH2RoadTripRawObject = 0;
    g_FH2RoadTripTapCalls = 0;
    g_FH2RoadTripLastLoggedCalls = -1;
    g_FH2RoadTripTick = 0;
    g_FH2RoadTripLastObject = 0;
    g_FH2RoadTripLastWord280 = 0xFFFFFFFF;
    g_FH2RoadTripLastWord1EC = 0xFFFFFFFF;
    g_FH2RoadTripLastWord94 = 0xFFFFFFFF;
    g_FH2RoadTripLast4D = 0xFF;

    g_FH2RoadTripSaw281 = 0;
    g_FH2RoadTripSaw282 = 0;
    g_FH2RoadTripSaw1EC = 0;
    g_FH2RoadTripSaw1ED = 0;
    g_FH2RoadTripFirst281Call = 0;
    g_FH2RoadTripFirst282Call = 0;
    g_FH2RoadTripFirst1ECCall = 0;
    g_FH2RoadTripFirst1EDCall = 0;
    g_FH2RoadTripLastEventMaskLogged = -1;

    g_FH2RequestTraceState = 0;
    g_FH2RequestBaselineCall = 0;
    g_FH2RequestCompletionCall = 0;
    g_FH2RequestBaselinePtr = 0;
    g_FH2RequestCompletionPtr = 0;
    g_FH2RequestBaselineVtable = 0;
    g_FH2RequestCompletionVtable = 0;
    g_FH2RequestCompletion281 = 0;
    g_FH2RequestCompletion282 = 0;
    g_FH2RequestCompletion1EC = 0;
    g_FH2RequestCompletion1ED = 0;
    g_FH2RequestTraceLogged = FALSE;
    g_FH2PayloadPtrCount = 0;
    g_FH2PayloadCompletionCaptured = FALSE;
    g_FH2PayloadLogged = FALSE;

    g_FH2MarkerSequence = 0;
    FH2_ResetMarkerState(0);

    PatchInJump(tap, (DWORD)&FH2_RoadTripStateTapHook, FALSE);
    g_FH2RoadTripTapInstalled = TRUE;

    FH2_Log("v0.8.3 ROADTRIP provenance profiler armed; retail completion dispatch preserved.");
    FH2_Log("v0.8.3 Wireshark markers -> 192.168.137.1:36099.");
    return TRUE;
}

// v0.8.31: the worker thread inspects game objects that the game can free at any moment. Catch any access violation
// here so a stale pointer can never reach DashLaunch's last-chance handler (which kills the game).
static volatile LONG g_FH2WorkerFaults = 0;
static VOID FH2_WorkerTickSafe()
{
    __try { FH2_RoadTripStateTick(); }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        LONG n = InterlockedIncrement(&g_FH2WorkerFaults);
        if (n <= 3) FH2_Log("v0.8.31 worker: caught fault in RoadTripStateTick (#%d)", n);
    }
    __try { FH2_ProbeTick(); }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        LONG n = InterlockedIncrement(&g_FH2WorkerFaults);
        if (n <= 3) FH2_Log("v0.8.31 worker: caught fault in ProbeTick (#%d)", n);
    }
}


// v0.9.19: result tracking for the XGI session calls, polled every loop iteration (50 ms).
static VOID FH2_XgiPollSafe()
{
    __try { FH2_XgiPoll(); }
    __except (EXCEPTION_EXECUTE_HANDLER) { }
    __try { FH2_StuckWatch(); }   // v1.0.29
    __except (EXCEPTION_EXECUTE_HANDLER) { }
}

// =============================================================================
// v0.9.5: invite / relaunch state poller (read-only).
//
// Static analysis of the game shows where a join invite lives after the soft relaunch:
//   * app object pointer     *(0x83422224)  (created by 0x825CD328 -> ctor 0x82493668)
//       app+0x27  byte  "launched with launch data" flag, set when GetLaunchDataSize == 0x58
//       app+0x1F0 dword pointer to the 0x58-byte invite buffer until startup stashes it
//   * invite manager pointer *(0x8344DA6C)  (object size 0x78, stash function 0x829D1E40)
//       mgr+0x04  state (1 = invite pending, 2 = reboot issued, 0 = cleared)
//       mgr+0x08  copy of the 0x58-byte invite block (userIndex, XINVITE_INFO)
//       mgr+0x1C  title id inside the block      mgr+0x60  matched local user object
//       mgr+0x68/0x69/0x6A flag bytes (0x6A = pending)
// The validator at 0x829E06E8 drops the invite (state -> 0) if the title id is wrong or no local
// user matches the invite's user index.
//
// Hooks installed 3-4 s after the relaunch cannot see the earliest startup calls, so this worker
// watches those fields directly every 20 ms, starting before the relaunch (it is armed by the
// first FH2 detection and keeps running across relaunches), and logs every CHANGE with a
// millisecond offset. It also samples the Live sign-in state and the multiplayer privilege once
// per second. It only runs when the log option is enabled in FH2Revival.ini.
// =============================================================================
#define FH2_V095_APP_PTR_ADDR 0x83422224
#define FH2_V095_MGR_PTR_ADDR 0x8344DA6C
#define FH2_V095_LINE_CAP 900

typedef DWORD   (NTAPI* pFH2_V095_UserGetSigninState)(DWORD userIndex);
typedef HRESULT (NTAPI* pFH2_V095_UserGetXUID)(DWORD userIndex, DWORD flags, PULONGLONG xuidOut);
typedef DWORD   (NTAPI* pFH2_V095_UserCheckPrivilege)(DWORD userIndex, DWORD privilege, PBOOL result);
typedef BOOL    (NTAPI* pFH2_V095_UserIsOnlineEnabled)(DWORD userIndex);
typedef DWORD   (NTAPI* pFH2_V099_UserGetSigninInfo)(DWORD userIndex, DWORD flags, PVOID info);

struct FH2V095Snap
{
    DWORD app, mgr;
    DWORD a27, a1f0;
    DWORD m4, m68, m69, m6a, m60, m1c, m8;
};

struct FH2V095Ctx
{
    FH2V095Snap last;
    BOOL haveLast;
    DWORD lastSignTick;
    DWORD signKey[16];
    BOOL haveSign;
    DWORD dumpKey;
    DWORD lastA1f0Dumped;
    LONG blockDumps;
};

static volatile LONG g_FH2_V095_PollStarted = 0;
static volatile LONG g_FH2_V095_PollDone = 0;
static volatile LONG g_FH2_V095_Lines = 0;
static volatile DWORD g_FH2_V095_Epoch = 0;
static volatile DWORD g_FH2_V095_LastFh2Tick = 0;

#define FH2_V095_SAY(...) do { LONG _n = InterlockedIncrement(&g_FH2_V095_Lines); \
    if (_n <= FH2_V095_LINE_CAP) FH2_Log(__VA_ARGS__); \
    else if (_n == FH2_V095_LINE_CAP + 1) FH2_Log("v0.9.5 POLL: line cap reached for this game instance."); } while (0)

static BOOL FH2_V095_RD(DWORD addr, DWORD* out)
{
    if (addr < 0x10000 || (addr & 3) != 0 || !MmIsAddressValid((PVOID)addr))
        return FALSE;
    __try { *out = *(volatile DWORD*)addr; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
    return TRUE;
}

static VOID FH2_V095_Sample(FH2V095Snap* s)
{
    DWORD v = 0;
    memset(s, 0, sizeof(*s));

    if (FH2_V095_RD(FH2_V095_APP_PTR_ADDR, &v)) s->app = v;
    if (FH2_V095_RD(FH2_V095_MGR_PTR_ADDR, &v)) s->mgr = v;

    if (s->app >= 0x10000)
    {
        if (FH2_V095_RD(s->app + 0x24, &v)) s->a27 = v & 0xFF;     // byte +0x27 = low byte of the big-endian dword at +0x24
        if (FH2_V095_RD(s->app + 0x1F0, &v)) s->a1f0 = v;
    }
    if (s->mgr >= 0x10000)
    {
        if (FH2_V095_RD(s->mgr + 0x04, &v)) s->m4 = v;
        if (FH2_V095_RD(s->mgr + 0x68, &v))
        {
            s->m68 = (v >> 24) & 0xFF;
            s->m69 = (v >> 16) & 0xFF;
            s->m6a = (v >> 8) & 0xFF;
        }
        if (FH2_V095_RD(s->mgr + 0x60, &v)) s->m60 = v;
        if (FH2_V095_RD(s->mgr + 0x1C, &v)) s->m1c = v;
        if (FH2_V095_RD(s->mgr + 0x08, &v)) s->m8 = v;
    }
}

static VOID FH2_V095_DumpBlock(const CHAR* label, DWORD base)
{
    DWORD d[22];
    for (int i = 0; i < 22; ++i)
    {
        d[i] = 0xFFFFFFFF;
        FH2_V095_RD(base + i * 4, &d[i]);
    }
    FH2_V095_SAY("v0.9.5 BLOCK %s @0x%08X +00: %08X %08X %08X %08X %08X %08X", label, base, d[0], d[1], d[2], d[3], d[4], d[5]);
    FH2_V095_SAY("v0.9.5 BLOCK %s        +18: %08X %08X %08X %08X %08X %08X", label, d[6], d[7], d[8], d[9], d[10], d[11]);
    FH2_V095_SAY("v0.9.5 BLOCK %s        +30: %08X %08X %08X %08X %08X %08X", label, d[12], d[13], d[14], d[15], d[16], d[17]);
    FH2_V095_SAY("v0.9.5 BLOCK %s        +48: %08X %08X %08X %08X", label, d[18], d[19], d[20], d[21]);
}

static VOID FH2_V095_PollOnce(FH2V095Ctx* c, DWORD now)
{
    FH2V095Snap s;
    DWORD epoch = g_FH2_V095_Epoch;
    DWORD ms = now - epoch;

    FH2_V095_Sample(&s);

    // v1.0.23: log-file hold.  Both v1.0.22 freezes (9:38 and 9:45) stopped the whole console, including this thread, about 50 ms
    // after the multiplayer-privilege check of an invite join, in the middle of a log/heartbeat file write.  While the invite
    // manager is in a pending state (1..12) and for 8 s after it returns to 0 (the relaunch gap), at most 40 s in all, no file is
    // opened: the lines stay in the queue and are written afterwards.  FH2Synth.txt word nohold turns this off.
    // v1.0.28: latelog.  The relaunch for an invite join froze blub's console about 12 s after the title start, right after the sign-in
    // request, with logging on (and not with logging off).  With latelog no log or heartbeat file is opened for the first N seconds
    // after every title start (default 120); the lines stay in the queue (the first ~300 are kept) and are written afterwards.
    BOOL lateActive = FALSE;
    {
        extern BOOL g_FH2LateLog; extern DWORD g_FH2LateMs;
        lateActive = g_FH2LateLog && (DWORD)(now - g_FH2_V095_Epoch) < g_FH2LateMs;
    }
    {
        extern BOOL g_FH2NoHold;
        static DWORD holdStart = 0, holdLast = 0, holdBegan = 0;
        if (g_FH2NoHold)
        {
            extern BOOL g_FH2LateLog;
            if (g_FH2LateLog)
            {
                LONG wantL = lateActive ? 1 : 0;
                if (wantL != g_FH2LogHold)
                {
                    InterlockedExchange(&g_FH2LogHold, wantL);
                    if (!wantL) FH2_Log("v1.0.28 latelog: log-file writes started (%u ms after the title start)", (unsigned)(now - g_FH2_V095_Epoch));
                }
            }
        }
        else
        {
            BOOL pending = (s.mgr >= 0x10000 && s.m4 >= 1 && s.m4 <= 12);
            if (pending)
            {
                if (holdStart == 0) { holdStart = now; holdBegan = now; FH2_Log("v1.0.23 hold: log-file writes paused (invite state %u)", s.m4); }
                holdLast = now;
            }
            else if (holdStart != 0 && (now - holdLast) >= 8000) holdStart = 0;
            LONG want = (holdStart != 0 && (now - holdStart) < 40000) ? 1 : 0;
            if (lateActive) want = 1;   // v1.0.28
            if (want != g_FH2LogHold)
            {
                InterlockedExchange(&g_FH2LogHold, want);
                if (!want) FH2_Log("v1.0.23 hold: log-file writes resumed after %u ms", now - holdBegan);
            }
        }
    }

    // The app object disappearing means the previous game instance was torn down: restart the clock
    // so every offset below is relative to the new instance.
    if (c->haveLast && c->last.app != 0 && s.app == 0)
    {
        g_FH2_V095_Epoch = now;
        InterlockedExchange(&g_FH2_V095_Lines, 0);
        c->dumpKey = 0;
        c->lastA1f0Dumped = 0;
        c->blockDumps = 0;
        c->haveSign = FALSE;
        FH2_V095_ResetTraceCounters();
        FH2_V095_SAY("v0.9.5 POLL: game instance torn down (app object cleared). New epoch tick=%u", now);
        ms = 0;
    }

    if (!c->haveLast || memcmp(&s, &c->last, sizeof(s)) != 0)
    {
        FH2_V095_SAY("v0.9.5 STATE +%ums: app=0x%08X a27=%u a1f0=0x%08X | mgr=0x%08X state=%u pend6A=%u f68=%u f69=%u user60=0x%08X title=0x%08X userIdx=%u",
            ms, s.app, s.a27, s.a1f0, s.mgr, s.m4, s.m6a, s.m68, s.m69, s.m60, s.m1c, s.m8);

        // Dump the invite block the first time a given pending state is seen.
        DWORD key = (s.m4 << 24) | (s.m6a << 16) | (s.m68 << 8) | (s.m60 ? 1 : 0);
        if (s.mgr >= 0x10000 && s.m4 != 0 && key != c->dumpKey && c->blockDumps < 6)
        {
            c->dumpKey = key;
            c->blockDumps++;
            FH2_V095_DumpBlock("mgr+8", s.mgr + 8);
        }
        if (s.a1f0 >= 0x10000 && s.a1f0 != c->lastA1f0Dumped)
        {
            c->lastA1f0Dumped = s.a1f0;
            FH2_V095_DumpBlock("app+1F0", s.a1f0);
        }
        c->last = s;
        c->haveLast = TRUE;
    }

    // Live sign-in / privilege sample, once per second for the first two minutes of an instance.
    if (now - c->lastSignTick >= 1000 && ms < 120000)
    {
        static pFH2_V095_UserGetSigninState pState = NULL;
        static pFH2_V095_UserGetXUID pXuid = NULL;
        static pFH2_V095_UserCheckPrivilege pPriv = NULL;
        static pFH2_V095_UserIsOnlineEnabled pOnline = NULL;
        static pFH2_V099_UserGetSigninInfo pInfo = NULL;
        if (!pState)
        {
            pState = (pFH2_V095_UserGetSigninState)ResolveFunction("xam.xex", 528);
            pXuid = (pFH2_V095_UserGetXUID)ResolveFunction("xam.xex", 522);
            pPriv = (pFH2_V095_UserCheckPrivilege)ResolveFunction("xam.xex", 530);
            pOnline = (pFH2_V095_UserIsOnlineEnabled)ResolveFunction("xam.xex", 545);
            pInfo = (pFH2_V099_UserGetSigninInfo)ResolveFunction("xam.xex", 551);
        }
        c->lastSignTick = now;

        DWORD st = pState ? pState(0) : 0xFFFFFFFF;
        ULONGLONG x1 = 0, x2 = 0;
        HRESULT h1 = pXuid ? pXuid(0, 1, &x1) : (HRESULT)0xFFFFFFFF;
        HRESULT h2 = pXuid ? pXuid(0, 2, &x2) : (HRESULT)0xFFFFFFFF;
        BOOL mp = FALSE;
        DWORD hp = pPriv ? pPriv(0, 254, &mp) : 0xFFFFFFFF;
        DWORD onl = pOnline ? (pOnline(0) ? 1 : 0) : 0xFF;

        // v0.9.9: XUSER_SIGNIN_INFO with flags 0 (what a title that passes no XUID flag sees) and with the two documented flags.
        DWORD infoRc[3] = { 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF };
        ULONGLONG infoXuid[3] = { 0, 0, 0 };
        DWORD infoFlags[3] = { 0, 0, 0 }, infoState[3] = { 0, 0, 0 };
        if (pInfo)
        {
            static const DWORD tryFlags[3] = { 0, 1, 2 };
            for (int k = 0; k < 3; ++k)
            {
                BYTE ib[64]; memset(ib, 0, sizeof(ib));
                infoRc[k] = pInfo(0, tryFlags[k], ib);
                infoXuid[k] = ((ULONGLONG)*(DWORD*)(ib + 0) << 32) | *(DWORD*)(ib + 4);
                infoFlags[k] = *(DWORD*)(ib + 8);
                infoState[k] = *(DWORD*)(ib + 12);
            }
        }
        DWORD key[16];
        memset(key, 0, sizeof(key));
        for (int k = 0; k < 3; ++k)
        {
            key[8 + k * 2] = (DWORD)(infoXuid[k] >> 32) ^ (DWORD)infoXuid[k] ^ infoRc[k];
            key[9 + k * 2] = infoFlags[k] ^ (infoState[k] << 8);
        }

        key[0] = st; key[1] = (DWORD)h1; key[2] = (DWORD)(x1 >> 32); key[3] = (DWORD)x1;
        key[4] = (DWORD)h2; key[5] = (DWORD)(x2 ^ (x2 >> 32)); key[6] = hp ^ (mp ? 0x100 : 0); key[7] = onl;
        if (!c->haveSign || memcmp(key, c->signKey, sizeof(key)) != 0)
        {
            memcpy(c->signKey, key, sizeof(key));
            c->haveSign = TRUE;
            FH2_V095_SAY("v0.9.9 SIGNINFO +%ums: flags0 rc=0x%08X xuid=0x%08X%08X info=0x%X state=%u | flags1 rc=0x%08X xuid=0x%08X%08X | flags2 rc=0x%08X xuid=0x%08X%08X",
                ms, infoRc[0], (DWORD)(infoXuid[0] >> 32), (DWORD)infoXuid[0], infoFlags[0], infoState[0],
                infoRc[1], (DWORD)(infoXuid[1] >> 32), (DWORD)infoXuid[1], infoRc[2], (DWORD)(infoXuid[2] >> 32), (DWORD)infoXuid[2]);
            FH2_V095_SAY("v0.9.5 SIGNIN +%ums: state=%u (0=none 1=local 2=live) onlineEnabled=%u xuid[flag1,offline-style]=0x%08X%08X hr=0x%08X xuid[flag2,online]=0x%08X%08X hr=0x%08X multiplayerPriv(254)=%u hr=0x%08X",
                ms, st, onl, (DWORD)(x1 >> 32), (DWORD)x1, (DWORD)h1, (DWORD)(x2 >> 32), (DWORD)x2, (DWORD)h2, mp ? 1 : 0, hp);
        }
    }
}


// v0.9.20: heartbeat.  Once a second (only while FH2 runs) ONE short line overwrites FH2P2P_HB.txt.  It never grows.
// After a freeze the file shows the last second the plugin was alive and the game-side counters at that moment: if the
// time stops, the whole console hung; if the time keeps going but xgi/recv stop, only the game hung.
static VOID FH2_V0920_Heartbeat(DWORD now, DWORD title)
{
    static DWORD lastHb = 0;
    if (title != ForzaHorizon2 || !g_FH2LogEnabled) return;
    if (g_FH2LogHold) return;   // v1.0.23: no file I/O while an invite join runs
    if (lastHb != 0 && (now - lastHb) < 1000) return;
    lastHb = now;
    DWORD xs = 0, sn = 0, rc = 0;
    FH2_HbSnap(&xs, &sn, &rc);
    SYSTEMTIME st; GetLocalTime(&st);
    CHAR line[200];
    MEMORYSTATUS ms; ms.dwLength = sizeof(ms); GlobalMemoryStatus(&ms);   // v0.9.26: free memory (MB) in the heartbeat
    sprintf_s(line, sizeof(line), "%02u:%02u:%02u tick=%u xgi=%u send=%u recv=%u freePhysMB=%u freeVirtMB=%u pollPhase=%u pollLoops=%u\r\n", st.wHour, st.wMinute, st.wSecond, now, xs, sn, rc,
        (DWORD)(ms.dwAvailPhys >> 20), (DWORD)(ms.dwAvailVirtual >> 20), g_FH2PollPhase, g_FH2PollLoops);
    HANDLE h = CreateFile(MOUNT_POINT "\\FH2P2P_HB.txt", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD w = 0; WriteFile(h, line, (DWORD)strlen(line), &w, NULL);
    CloseHandle(h);
}

// v1.0.6: note every call of the game's popup builder (0x82887020: r3 = error index, r4 = popup type, caller LR) so the log shows which
// code path produced the NO NETWORK ACCESS popup.  The game thread only writes four words into a ring; the poll thread logs them.
static VOID FH2_FlushCode(VOID* p, DWORD bytes);
// v1.0.50 build 5: two builds of the game exist.  The one WITH the title update calls a far register-save helper (0x832FFF40..0x832FFF88, it also stores a
// return-address cookie) from every function prologue; the one WITHOUT it (what xblGhost's console runs) is the same code with the prologue word pointing at the
// near copy of the helper (0x82C01410..) or an inline "stw r12,-8(r1)".  Every other word of the hooked functions is identical (checked against the logs).
// FH2_PW(site, farWord): TRUE when the word at 'site' is the far-helper call 'farWord' (the form every hook check was written for) OR its no-title-update
// equivalent: the same call into the near copy (same register set), or the inline store for the "stw r12,-8(r1)" entry.
static BOOL FH2_PW(const DWORD* site, DWORD farWord)
{
	DWORD w = *site;
	if (w == farWord) return TRUE;
	if ((farWord >> 26) != 18 || (farWord & 3) != 1) return FALSE;
	LONG off = (LONG)(farWord & 0x03FFFFFC);
	if (off & 0x02000000) off -= 0x04000000;
	DWORD at = (DWORD)site;
	DWORD tgt = at + (DWORD)off;
	if (tgt < 0x832FFF40 || tgt > 0x832FFF88) return FALSE;
	if (tgt == 0x832FFF88 && w == 0x9181FFF8) return TRUE;   // stw r12,-8(r1) written inline
	DWORD nt = tgt - 0x832FFF40 + 0x82C01410;
	return w == (0x48000001u | ((nt - at) & 0x03FFFFFCu));
}
static volatile DWORD g_FH2PopupN = 0;
static DWORD g_FH2PopupRing[16][4];
static BOOL g_FH2PopupHookInstalled = FALSE;
VOID FH2_PopupNote(DWORD idx, DWORD type, DWORD caller)
{
	DWORD n = g_FH2PopupN;
	DWORD* e = g_FH2PopupRing[n & 15];
	e[0] = GetTickCount(); e[1] = idx; e[2] = type; e[3] = caller;
	g_FH2PopupN = n + 1;
}
__declspec(naked) VOID FH2_PopupHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x60(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r12, 0x48(r1)
		mr      r5, r12
		bl      FH2_PopupNote
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r12, 0x48(r1)
		addi    r1, r1, 0x60

		// the instructions this hook replaced at 0x82887020: mflr r12 / bl 0x832FFF40 / stwu r1,-0x160(r1) / mr r30,r3
		lis     r11, 0x832F
		ori     r11, r11, 0xFF40
		mtctr   r11
		bctrl
		stwu    r1, -0x160(r1)
		mr      r30, r3

		lis     r11, 0x8288
		ori     r11, r11, 0x7030
		mtctr   r11
		bctr
	}
}

// v1.0.47: black FESTIVAL tile.  The game shows a destination picture by asking its own database "SELECT ImagePath FROM RoadTripLocations WHERE Id = %u"
// and loading ...\\DestinationImages\\Images_<size>\\Dest_<ImagePath>_<size>.xds from Textures.zip.  Festival (Id 0) has ImagePath "Festival", but the shipped zip
// has no Dest_Festival_*.xds, so the tile is drawn black.  Three call sites (372x372/1280x720, 372x183, 185x372) load the SQL text address with a lis/addi pair;
// point each at a copy of the query that answers another picture name for Id 0.  Pure data/instruction-word patch, nothing is hooked.
static CHAR g_FH2FestSqlA[192];   // SELECT ImagePath ...
static CHAR g_FH2FestSqlB[192];   // SELECT Name, ImagePath ...
static BOOL FH2_FestPicSite(DWORD lisAddr, DWORD addiAddr, DWORD origAddi, const CHAR* sql)
{
	DWORD* pl = (DWORD*)lisAddr;
	DWORD* pa = (DWORD*)addiAddr;
	DWORD a = (DWORD)sql;
	DWORD hi = ((a + 0x8000) >> 16) & 0xFFFF, lo = a & 0xFFFF;
	if (pl[0] == 0x3D608204 && pa[0] == origAddi)
	{
		pl[0] = 0x3D600000 | hi;          // lis r11, hi
		pa[0] = 0x388B0000 | lo;          // addi r4, r11, lo
		FH2_FlushCode(pl, 4);
		FH2_FlushCode(pa, 4);
		FH2_Log("v1.0.47 Festival picture: query redirected at 0x%08X/0x%08X.", lisAddr, addiAddr);
		return TRUE;
	}
	if ((pl[0] & 0xFFFF0000) == 0x3D600000 && (pa[0] & 0xFFFF0000) == 0x388B0000)
		FH2_Log("v1.0.47 Festival picture: already redirected at 0x%08X.", lisAddr);
	else
		FH2_Log("v1.0.47 Festival picture patch SKIPPED at 0x%08X (found %08X %08X).", lisAddr, pl[0], pa[0]);
	return FALSE;
}
static VOID FH2_FestPicPatch()
{
	extern CHAR g_FH2FestPic[40];
	CHAR nm[40]; int n = 0;
	for (; n < 31 && g_FH2FestPic[n]; ++n) nm[n] = g_FH2FestPic[n];
	nm[n] = 0;
	if (!n) { static const CHAR dflt[] = "NiceMassena"; memcpy(nm, dflt, sizeof(dflt)); }
	// build the two queries by plain copying (no printf family): head + name + tail
	static const CHAR headA[] = "SELECT CASE Id WHEN 0 THEN '";
	static const CHAR headB[] = "SELECT Name, CASE Id WHEN 0 THEN '";
	static const CHAR tail[]  = "' ELSE ImagePath END ImagePath FROM RoadTripLocations WHERE Id = %u";
	for (int k = 0; k < 2; ++k)
	{
		CHAR* o = k ? g_FH2FestSqlB : g_FH2FestSqlA;
		const CHAR* h = k ? headB : headA;
		DWORD hl = (DWORD)strlen(h), nl = (DWORD)strlen(nm), tl = (DWORD)strlen(tail);
		memcpy(o, h, hl); memcpy(o + hl, nm, nl); memcpy(o + hl + nl, tail, tl + 1);
	}
	FH2_Log("v1.0.47 Festival tile picture -> %s.", nm);
	FH2_FestPicSite(0x827ADDFC, 0x827ADE04, 0x388BFA64, g_FH2FestSqlA);   // 372x372 / 1280x720 (lobby, vote)
	FH2_FestPicSite(0x826E8138, 0x826E8140, 0x388BFA64, g_FH2FestSqlA);   // 372x183
	FH2_FestPicSite(0x826977EC, 0x826977F8, 0x388B9F18, g_FH2FestSqlB);   // 185x372
}

static VOID FH2_InstallPopupHook()
{
	DWORD* p = (DWORD*)0x82887020;
	if (p[0] == 0x7D8802A6 && FH2_PW(p + 1, 0x48A78F1D) && p[2] == 0x9421FEA0 && p[3] == 0x7C7E1B78)
	{
		PatchInJump(p, (DWORD)&FH2_PopupHook, FALSE);
		FH2_FlushCode(p, 16);
		g_FH2PopupHookInstalled = TRUE;
		FH2_Log("v1.0.6 popup note hook installed at 0x82887020.");
	}
	else
		FH2_Log("v1.0.6 popup note hook SKIPPED (found %08X %08X %08X %08X).", p[0], p[1], p[2], p[3]);
}

// v1.0.12: every state change of the game's lobby / party state machine goes through one function (0x829E31F8: r3 = object, r4 = new state,
// object+0x2C = current state; the callers are the individual transitions and their timeouts).  Note each call (old state, new state, caller LR and two
// return addresses further up the stack) so the log shows which transition ended the free-roam invite and why.  Game thread: only writes a ring.
static volatile DWORD g_FH2LobbyN = 0;
static DWORD g_FH2LobbyRing[32][8];
static DWORD g_FH2LobbyPay[32][17];   // v1.0.100: the 0x3C-byte launch info block (lobby+0xC0, 15 words), lobby+0xB8/+0xBC, and +0x1B4 (what 0x829D6CB8 sends to the flow manager) at each state change
static DWORD g_FH2LobbyCtx[32][12];   // v1.0.97: what the lobby object and the game's global state (0x8342BA58 -> word0, 0x18 = the value that sends a joiner back to the lobby) looked like at each state change
static BOOL g_FH2LobbyHookInstalled = FALSE;
VOID FH2_LobbyNote(DWORD obj, DWORD newState, DWORD caller, DWORD sp)
{
	DWORD n = g_FH2LobbyN;
	DWORD* e = g_FH2LobbyRing[n & 31];
	DWORD oldState = 0xFFFFFFFF;
	if (obj >= 0x10000 && obj < 0x9FFFFF00 && MmIsAddressValid((PVOID)(obj + 0x2C)))
		oldState = *(volatile DWORD*)(obj + 0x2C);
	e[0] = GetTickCount(); e[1] = obj; e[2] = oldState; e[3] = newState; e[4] = caller; e[5] = 0; e[6] = 0; e[7] = 0;
	{   // v1.0.97: plain reads only
		DWORD* c = g_FH2LobbyCtx[n & 31];
		for (int q = 0; q < 12; ++q) c[q] = 0xFFFFFFFF;
		DWORD* pl = g_FH2LobbyPay[n & 31];
		for (int q = 0; q < 17; ++q) pl[q] = 0xFFFFFFFF;
		if (obj >= 0x10000 && obj < 0x9FFFFF00 && MmIsAddressValid((PVOID)obj) && MmIsAddressValid((PVOID)(obj + 0x1C0)))
		{
			for (int q = 0; q < 15; ++q) pl[q] = *(volatile DWORD*)(obj + 0xC0 + 4 * q);
			pl[15] = *(volatile DWORD*)(obj + 0xB8); pl[16] = *(volatile DWORD*)(obj + 0xBC);
		}
		DWORD gp = *(volatile DWORD*)0x8342BA58;
		c[0] = gp;
		if (gp >= 0x10000 && gp < 0x9FFFFF00 && MmIsAddressValid((PVOID)gp)) c[1] = *(volatile DWORD*)gp;
		if (obj >= 0x10000 && obj < 0x9FFFFF00 && MmIsAddressValid((PVOID)obj) && MmIsAddressValid((PVOID)(obj + 0x9B8)))
		{
			c[2] = *(volatile DWORD*)(obj + 0x28);
			c[3] = *(volatile DWORD*)(obj + 0x30);
			c[4] = *(volatile DWORD*)(obj + 0x54);
			c[5] = *(volatile DWORD*)(obj + 0x150);
			c[6] = *(volatile DWORD*)(obj + 0x154);
			c[7] = ((DWORD)*(volatile BYTE*)(obj + 0xAD) << 24) | ((DWORD)*(volatile BYTE*)(obj + 0xAE) << 16) | ((DWORD)*(volatile BYTE*)(obj + 0xFC) << 8) | (DWORD)*(volatile BYTE*)(obj + 0x158);
			c[8] = *(volatile DWORD*)(obj + 0x10C);
			c[9] = ((DWORD)*(volatile BYTE*)(obj + 0x140) << 24) | ((DWORD)*(volatile BYTE*)(obj + 0x9B4) << 16) | ((DWORD)*(volatile BYTE*)(obj + 0x1D0) << 8) | (DWORD)*(volatile BYTE*)(obj + 0x1D1);
			c[10] = *(volatile DWORD*)(obj + 0x60);
			c[11] = *(volatile DWORD*)(obj + 0x34);
		}
	}
	DWORD s = sp;
	for (int k = 0; k < 3; ++k)
	{
		if (s < 0x70000000 || s >= 0x80000000 || (s & 7) || !MmIsAddressValid((PVOID)s)) break;
		DWORD prev = *(volatile DWORD*)s;
		if (prev <= s || prev >= 0x80000000 || (prev & 7) || !MmIsAddressValid((PVOID)(prev - 8))) break;
		DWORD ra = *(volatile DWORD*)(prev - 8);
		if (ra < 0x82000000 || ra >= 0x84000000) break;
		e[5 + k] = ra;
		s = prev;
	}
	g_FH2LobbyN = n + 1;
}
__declspec(naked) VOID FH2_LobbyHook()
{
	__asm
	{
		mflr    r12
		mr      r6, r1
		stwu    r1, -0x60(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r12, 0x48(r1)
		mr      r5, r12
		bl      FH2_LobbyNote
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r12, 0x48(r1)
		addi    r1, r1, 0x60

		// the instructions this hook replaced at 0x829E31F8: mflr r12 / bl 0x832FFF74 / stwu r1,-0x80(r1) / lbz r11,0x9B4(r3)
		lis     r10, 0x832F
		ori     r10, r10, 0xFF74
		mtctr   r10
		bctrl
		stwu    r1, -0x80(r1)
		lbz     r11, 0x9B4(r3)

		lis     r10, 0x829E
		ori     r10, r10, 0x3208
		mtctr   r10
		bctr
	}
}


// v1.0.55/56: THE START GATE.  The host of a lobby starts the series countdown only while CLobby::DoesMeetLaunchRequirements returns true (it is called only
// from the launch check).  In the build I analysed it is at 0x829E48A0; this console's code is not byte-identical there (several older hooks report SKIPPED),
// so v1.0.56 FINDS the function by its code pattern and reads every address / field offset out of its own instructions.  The function is replaced by a C
// version that does exactly what the original does:  (humans present >= min) && nobody in a race && (f96c != 0 || type == 0xB) && flag980 == 0 && L+4 != 3.
// Game thread: the replacement only reads memory and writes globals; the poll thread logs them as "v1.0.55 MEET".  With ini SoloStart = true it also answers
// "true" for a host that is alone in a waiting lobby, so the countdown starts without a 2nd player.
static volatile DWORD g_FH2MeetN = 0;
static volatile DWORD g_FH2MeetV[16];
static volatile DWORD g_FH2MeetLogged = 0;
static BOOL g_FH2MeetHookInstalled = FALSE;
static DWORD g_FH2MeetCountFn = 0, g_FH2MeetPredA = 0, g_FH2MeetPredB = 0;
static DWORD g_FH2MeetOffMin = 0, g_FH2MeetOff96C = 0, g_FH2MeetOffType = 0, g_FH2MeetOffFlag = 0, g_FH2MeetOffL = 0, g_FH2MeetTypeB = 0, g_FH2MeetLCmp = 0;
static const DWORD g_FH2MeetSig[30] = { 0x7D8802A6, 0x4891B6E5, 0xFBE1FFF0, 0x9421FFA0, 0x3D60829D, 0x7C7F1B78, 0x388B2090, 0x4BFFEA85, 0x817F08E8, 0x7F035840, 0x41980054, 0x3D60829D, 0x7FE3FB78, 0x388B2060, 0x4BFFEA69, 0x28030000, 0x4082003C, 0x817F096C, 0x2F0B0000, 0x409A0010, 0x817F0028, 0x2F0B000B, 0x409A0024, 0x897F0980, 0x280B0000, 0x40820018, 0x817F0974, 0x816B0004, 0x2F0B0003, 0x39600001 };
static DWORD FH2_SigNorm(DWORD w)
{
	DWORD op = w >> 26;
	if (op == 18) return w & 0xFC000003;
	if (op == 16) return w & 0xFFFF0003;
	if ((op >= 7 && op <= 15) || (op >= 24 && op <= 29) || (op >= 32 && op <= 55)) return w & 0xFFFF0000;
	return w;
}
static DWORD FH2_BlTarget(DWORD at, DWORD w) { LONG li = (LONG)(w & 0x03FFFFFC); if (li & 0x02000000) li -= 0x04000000; return at + (DWORD)li; }
// v1.0.83 / v1.0.89: Playground map card.  Log of v1.0.82: a good lobby asks for panel id 284 (0x11C) 0.2 - 0.9 s after the "joining session" dialog (id 151); a blank-card
// lobby never does.  What the game does when you come back from "change car" (and that makes the card appear) is the screen "show" step: 0x82FFBFE8 runs the base show
// method 0x82FF0990 on the lobby host (fires UI event 69BC3A61 on the lobby screen object) and then sets the lobby screen's two flag bytes (+0x371, +0x370) to 1.
// v1.0.83 repeated the on-show routine 0x82838C28 (did not work).  v1.0.89 repeats the "show" step instead: with ini CardFix = true, when a Playground host lobby
// has no panel 0.7 s after its on-show call (and at least 1.5 s after entering), it calls 0x82FF0990 on the lobby host from the game's own thread (the lobby gate
// runs every frame) and sets the two flag bytes, once per lobby, and logs what happened.  The host is the "this" of the on-show call (the same object).
extern BOOL g_FH2CardFix;
extern BOOL g_FH2CardRearm;   // v1.0.90
extern BOOL g_FH2CardShow;    // v1.0.92
static DWORD FH2_RdW(DWORD a);   // defined further down
static volatile DWORD g_FH2EnterTick = 0;      // tick of the last "joining session" dialog (screen id 151 = 0x97)
static volatile DWORD g_FH2Own153 = 0;       // v1.0.88: object of the last screen id 153 request (owner of the UI events the on-show routine fires)
static volatile DWORD g_FH2PaneTick = 0;       // tick of the last request for panel id 284
static volatile DWORD g_FH2OsThis = 0, g_FH2OsVt = 0, g_FH2OsTick = 0, g_FH2OsN = 0, g_FH2InRetry = 0;
static volatile DWORD g_FH2CardRetryEnter = 0; // value of g_FH2EnterTick this was handled for
static volatile DWORD g_FH2WinTick = 0, g_FH2WinSeq = 0;   // v1.0.84: start of the 5 s window in which UI events are logged (any screen request or on-show call restarts it)
static volatile DWORD g_FH2ShowThis = 0, g_FH2ShowTick = 0, g_FH2ShowN = 0, g_FH2InReplay = 0;   // v1.0.89: last call of the base show method 0x82FF0990
static volatile DWORD g_FH2ReplayTick = 0, g_FH2ReplayDone = 1;
VOID FH2_ShowNote(DWORD self, DWORD lr)   // v1.0.89: called at every entry of 0x82FF0990 (the host's base show method)
{
	if (g_FH2InReplay) return;
	DWORD now = GetTickCount();
	g_FH2ShowThis = self; g_FH2ShowTick = now; ++g_FH2ShowN;
	DWORD enter = g_FH2EnterTick;
	if (!enter || (now - enter) > 20000) return;   // only log around a lobby entry
	DWORD own = FH2_RdW(self + 8);
	FH2_Log("v1.0.89 SHOW: tick=%u sinceEnter=%dms host=%08X owner=%08X ownerVt=%08X lr=%08X onShowHost=%08X flags370=%02X%02X", now, (int)(now - enter), self, own,
		(own == 0xBAD0BAD0) ? 0xBAD0BAD0 : FH2_RdW(own), lr, g_FH2OsThis,
		(own == 0xBAD0BAD0 || !MmIsAddressValid((PVOID)(own + 0x371))) ? 0xEE : *(volatile BYTE*)(own + 0x370),
		(own == 0xBAD0BAD0 || !MmIsAddressValid((PVOID)(own + 0x371))) ? 0xEE : *(volatile BYTE*)(own + 0x371));
}
static VOID FH2_CardRetryTick(DWORD con, DWORD t28)
{
	DWORD now = GetTickCount();
	DWORD rt = g_FH2ReplayTick;
	if (rt && !g_FH2ReplayDone)   // report what followed the repeat
	{
		DWORD pn = g_FH2PaneTick;
		if (pn && (LONG)(pn - rt) >= 0) { FH2_Log("v1.0.89 CARD: panel 284 was requested %ums after the repeat", (DWORD)(pn - rt)); g_FH2ReplayDone = 1; }
		else if ((now - rt) > 4000) { FH2_Log("v1.0.89 CARD: no panel 284 request in the 4 s after the repeat (the card may still have appeared without one)"); g_FH2ReplayDone = 1; }
	}
	DWORD enter = g_FH2EnterTick;
	if (!enter || g_FH2CardRetryEnter == enter) return;
	DWORD age = now - enter;
	if (age < 1500) return;
	if (age > 15000) { g_FH2CardRetryEnter = enter; return; }
	if (t28 != 7 || *(volatile BYTE*)(con + 0x1D1) != 0) return;   // Playground only (type 7 with no AI players allowed)
	DWORD pane = g_FH2PaneTick, os = g_FH2OsTick, self = g_FH2OsThis;
	if (pane && (LONG)(pane - enter) >= 0) { g_FH2CardRetryEnter = enter; return; }   // the panel was built: nothing to do
	if (!os || (LONG)(os - enter) < 0 || !self)
	{
		if (age < 2500) return;   // on-show not seen yet, wait a little longer
		g_FH2CardRetryEnter = enter;
		FH2_Log("v1.0.83 CARD: no panel %ums after entering and no on-show call since entering to repeat (calls so far %u)", age, g_FH2OsN);
		return;
	}
	if ((now - os) < 700) return;   // a good lobby builds the panel in the same tick as the on-show call; give it a moment
	g_FH2CardRetryEnter = enter;
	if (!g_FH2CardFix)
	{
		FH2_Log("v1.0.83 CARD: no panel %ums after entering; on-show was called at +%ums (this=%08X); CardFix is off", age, (DWORD)(os - enter), self);
		return;
	}
	if (self < 0x10000 || self >= 0x9FFFF000 || (self & 3) || !MmIsAddressValid((PVOID)self) || *(volatile DWORD*)self != g_FH2OsVt)
	{
		FH2_Log("v1.0.89 CARD: no panel %ums after entering; the lobby host %08X is gone, not repeating", age, self);
		return;
	}
	DWORD own = FH2_RdW(self + 8);
	if (own == 0xBAD0BAD0 || own == 0 || FH2_RdW(own) != 0x8225F448 || !MmIsAddressValid((PVOID)(own + 0x371)))
	{
		FH2_Log("v1.0.89 CARD: no panel %ums after entering; lobby host %08X has no usable screen object (owner=%08X vt=%08X), not repeating", age, self, own, (own == 0xBAD0BAD0) ? 0xBAD0BAD0 : FH2_RdW(own));
		return;
	}
	FH2_Log("v1.0.89 CARD: no panel %ums after entering (on-show at +%ums); repeating the show step on host=%08X owner=%08X flags370=%02X%02X", age, (DWORD)(os - enter), self, own,
		*(volatile BYTE*)(own + 0x370), *(volatile BYTE*)(own + 0x371));
	g_FH2WinTick = now; ++g_FH2WinSeq;   // log the UI events the repeat fires
	g_FH2InReplay = 1;
	((VOID(*)(DWORD))0x82FF0990)(self);     // base show method: fires event 69BC3A61 on the lobby screen
	*(volatile BYTE*)(own + 0x371) = 1;     // what 0x82FFBFE8 does next: vfunc 0x68(owner, 1) and vfunc 0x58(owner, 1) (both are plain byte stores)
	*(volatile BYTE*)(own + 0x370) = 1;
	g_FH2InReplay = 0;
	g_FH2ReplayTick = GetTickCount(); g_FH2ReplayDone = 0;
	FH2_Log("v1.0.89 CARD: repeat finished");
}
#define FH2_SOLO_DELAY_MS 20000   // v1.0.59: how long the host must be alone in the waiting lobby before SoloStart kicks in
DWORD FH2_MeetNote(DWORD con)
{
	if (con < 0x10000 || con >= 0x9FFFF000 || !MmIsAddressValid((PVOID)(con + 0x980)) || !MmIsAddressValid((PVOID)(con + 0x9A0))) return 0;
	typedef DWORD (*MeetCountFn)(DWORD, DWORD);
	DWORD n1 = ((MeetCountFn)g_FH2MeetCountFn)(con, g_FH2MeetPredA);   // humans that are present (what the game counts first)
	DWORD n2 = ((MeetCountFn)g_FH2MeetCountFn)(con, g_FH2MeetPredB);   // players that are in a race (the game requires 0)
	DWORD minP = *(volatile DWORD*)(con + g_FH2MeetOffMin);
	// v1.0.96: Drivatars = true and this console hosts a lobby in which AI drivers are allowed (max-AI byte not 0; Playground has 0): the host alone is enough, whatever
	// minimum the server sent (it sends 2 unless the player is listed in solo_players.txt).  The log of a tester not listed there showed minPlayers=2 and result=0
	// all the time, with the 5-7 AI drivers in the lobby.  minP keeps the server's value for the log line; minEff is what the checks below use.
	DWORD minEff = minP;
	if (g_FH2Drivatars && *(volatile BYTE*)(con + 0x158) && *(volatile DWORD*)(con + g_FH2MeetOffType) == 7 && *(volatile BYTE*)(con + 0x1D1) != 0 && minEff > 1) minEff = 1;
	DWORD f96c = *(volatile DWORD*)(con + g_FH2MeetOff96C);
	DWORD f980 = *(volatile BYTE*)(con + g_FH2MeetOffFlag);
	DWORD t28 = *(volatile DWORD*)(con + g_FH2MeetOffType);
	DWORD t2c = *(volatile DWORD*)(con + 0x2C);
	DWORD t30 = *(volatile DWORD*)(con + 0x30);
	DWORD host = *(volatile BYTE*)(con + 0x158);
	DWORD cnt = *(volatile DWORD*)(con + 0x10C);
	if (host && t2c == 4) FH2_CardRetryTick(con, t28);   // v1.0.83
	DWORD lobj = *(volatile DWORD*)(con + g_FH2MeetOffL);
	DWORD ltype = 0xFFFFFFFF;
	if (lobj >= 0x10000 && lobj < 0x9FFFF000 && MmIsAddressValid((PVOID)(lobj + 4))) ltype = *(volatile DWORD*)(lobj + 4);
	// v1.0.60: settings word at +0x1D0 (byte 0 = max players, byte 1 = max AI players) and the number of AI players the game counts
	DWORD setw = *(volatile DWORD*)(con + 0x1D0);
	DWORD nAI = 0xFFFFFFFF;
	if (g_FH2MeetPredA > 8 && MmIsAddressValid((PVOID)(g_FH2MeetPredA - 8)) && (*(volatile DWORD*)(g_FH2MeetPredA - 8) >> 26) == 18) nAI = ((MeetCountFn)g_FH2MeetCountFn)(con, g_FH2MeetPredA - 8);
	// exactly what the original function computes
	DWORD ok = 1;
	if (n1 < minEff) ok = 0;
	else if (n2 != 0) ok = 0;
	else if (f96c == 0 && t28 != g_FH2MeetTypeB) ok = 0;
	else if (f980 != 0) ok = 0;
	else if (ltype == g_FH2MeetLCmp) ok = 0;
	DWORD force = 0;
	// v1.0.59: the log of the working solo start shows the only failing term for a lone host is f96c == 0 (it becomes 2 once a series has been launched);
	// humans = 1 and the minimum = 1 were already fine.  The host must have been alone in the waiting lobby for FH2_SOLO_DELAY_MS before the start is forced,
	// so a friend who is joining right now is not shut out by the countdown.
	static DWORD s_aloneSince = 0;
	// v1.0.78: the solo start only applies when the server allowed a minimum of 1 player (minP <= 1).  The server v83 sends the normal minimum (2) for Playground,
	// so a Playground host now waits for other players instead of getting the countdown after 20 s.
	BOOL aloneWaiting = (g_FH2SoloStart && host && t28 == 7 && t2c == 4 && t30 == 0 && n2 == 0 && f980 == 0 && ltype != g_FH2MeetLCmp && cnt <= 1 && minEff <= 1
		&& *(volatile BYTE*)(con + 0x1D1) != 0);   // v1.0.80: only a lobby that is allowed drivatars (max-AI byte not 0); Playground has 0, so its host waits for players whatever the server sends
	if (!aloneWaiting) s_aloneSince = 0;
	else if (!ok)
	{
		DWORD nowT = GetTickCount();
		if (s_aloneSince == 0) s_aloneSince = nowT;
		if ((DWORD)(nowT - s_aloneSince) >= FH2_SOLO_DELAY_MS) { force = 1; ok = 1; }
	}
	// v1.0.50 (build 2): HOLD THE COUNTDOWN WHILE THE GAME FLOW IS NOT READY.  Log 22:33-22:36: after the destination vote the flow manager sat in state 0x0D (loading
	// screen) for 145 s instead of the usual 4 s.  The lobby countdown ran behind that screen (this function kept answering "enough players"), the launch fired at
	// 22:34:50 while the flow was still in 0x0D, and the flow manager (0x825D4EF8) ignores every request unless its state is 0x18 -- so the launch was lost, the
	// lobby stayed marked "launched" (+30 = 1), and the lobby that finally appeared had no countdown (and no more calls to this function).  17 of 18 launches in that
	// log happened with state 0x18; the 18th is the lost one.  So: as a host, answer "not yet" when the state has been something other than 0x18 for 15 s or more
	// (the normal gap after a race is about 4 s, so normal intermissions are not touched).  When the state reaches 0x18 the countdown starts as usual.
	static DWORD s_notReadySince = 0;
	if (host)
	{
		DWORD gp = *(volatile DWORD*)0x8342BA58;
		if (gp >= 0x10000 && gp < 0x9FFFF000 && !(gp & 3) && MmIsAddressValid((PVOID)gp))
		{
			DWORD gs = *(volatile DWORD*)gp;
			DWORD nowH = GetTickCount();
			if (gs == 0x18) s_notReadySince = 0;
			else
			{
				if (s_notReadySince == 0) s_notReadySince = nowH;
				if (ok && (DWORD)(nowH - s_notReadySince) >= 15000)
				{
					ok = 0;
					static DWORD lastHeldSince = 0;
					if (lastHeldSince != s_notReadySince) { lastHeldSince = s_notReadySince; FH2_Log("v1.0.50 HOLD: flow state %08X for %ums, countdown held until it reaches 0x18", gs, (DWORD)(nowH - s_notReadySince)); }
				}
			}
		}
		else s_notReadySince = 0;
	}
	else s_notReadySince = 0;
	DWORD i = g_FH2MeetN;
	g_FH2MeetV[0] = n1; g_FH2MeetV[1] = n2; g_FH2MeetV[2] = minP; g_FH2MeetV[3] = f96c; g_FH2MeetV[4] = f980; g_FH2MeetV[5] = ltype;
	g_FH2MeetV[6] = t28; g_FH2MeetV[7] = t2c; g_FH2MeetV[8] = t30; g_FH2MeetV[9] = host; g_FH2MeetV[10] = cnt; g_FH2MeetV[11] = force;
	g_FH2MeetV[12] = ok; g_FH2MeetV[13] = setw; g_FH2MeetV[14] = nAI;
	g_FH2MeetN = i + 1;
	return ok;
}
// replaces the whole function: r3 = the lobby object, returns the bool in r3
__declspec(naked) VOID FH2_MeetHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x60(r1)
		stw     r12, 0x48(r1)
		bl      FH2_MeetNote
		clrlwi  r3, r3, 24
		lwz     r12, 0x48(r1)
		mtlr    r12
		addi    r1, r1, 0x60
		blr
	}
}
// v1.0.63/64 EXPERIMENT (with ini AiKeep = true, needs Log): the 5 AI drivers leave the lobby in one step ~4 s after the race starts (log of the v1.0.62 test), so no
// AI car is made.  CPlayerManager::RemoveAllLocalAIPlayers (0x825ECE68) removes every local AI player.  v1.0.63 switched it off completely and the lobby then
// ended with "You have been disconnected from the session" (the game also uses it when it leaves the hub lobby).  v1.0.64: it is only skipped while THIS console
// hosts a Pro lobby (type 7) that is launching / racing (state +2C = 5 or 6); every other call runs the game's own code.  Every call is noted in the log
// ("v1.0.64 AI: RemoveAllLocalAIPlayers ...").
static volatile DWORD g_FH2AiBlockN = 0, g_FH2AiBlockSkipped = 0;
static DWORD g_FH2AiBlockLr[8], g_FH2AiBlockState[8];
static BOOL g_FH2AiBlockInstalled = FALSE;
DWORD FH2_AiBlockNote(DWORD lr)
{
	DWORD n = g_FH2AiBlockN;
	DWORD con = *(volatile DWORD*)0x8344DA70;
	DWORD t28 = 0xFFFF, t2c = 0xFFFF, host = 0, skip = 0;
	if (con >= 0x10000 && con < 0x9FFFF000 && MmIsAddressValid((PVOID)(con + 0x160)))
	{
		t28 = *(volatile DWORD*)(con + 0x28); t2c = *(volatile DWORD*)(con + 0x2C); host = *(volatile BYTE*)(con + 0x158);
		if (t28 == 7) skip = 1;   // v1.0.71: any state, host or guest (the UI lobby screen calls this when you come back from the destination vote)
		(void)t2c; (void)host;
	}
	if (n < 8) { g_FH2AiBlockLr[n] = lr; g_FH2AiBlockState[n] = (t28 << 16) | ((t2c & 0xFF) << 8) | (skip << 1) | (host & 1); }
	g_FH2AiBlockN = n + 1;
	if (skip) g_FH2AiBlockSkipped = g_FH2AiBlockSkipped + 1;
	return skip;
}
__declspec(naked) VOID FH2_AiBlockHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x70(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r12, 0x54(r1)
		mr      r3, r12
		bl      FH2_AiBlockNote
		cmplwi  cr6, r3, 0
		bne     cr6, aib_skip
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r12, 0x54(r1)
		addi    r1, r1, 0x70
		b       aib_replay
aib_skip:
		lwz     r12, 0x54(r1)
		mtlr    r12
		addi    r1, r1, 0x70
		blr
aib_replay:
		// the instructions this hook replaced at 0x825ECE68: mflr r12 / bl 0x832FFF70 / stwu r1,-0x90(r1) / addi r26,r3,0x14   (r12 already holds LR)
		lis     r10, 0x832F
		ori     r10, r10, 0xFF70
		mtctr   r10
		bctrl
		stwu    r1, -0x90(r1)
		addi    r26, r3, 0x14
		lis     r10, 0x825E
		ori     r10, r10, 0xCE78
		mtctr   r10
		bctr
	}
}
static VOID FH2_InstallAiBlock()
{
	if (!g_FH2AiKeep || g_FH2AiBlockInstalled) return;
	DWORD* f = (DWORD*)0x825ECE68;
	if (!MmIsAddressValid((PVOID)f) || !MmIsAddressValid((PVOID)(f + 7))) { FH2_Log("v1.0.64 AI: block hook SKIPPED (address not valid)."); return; }
	if (f[0] == 0x7D8802A6 && FH2_PW(f + 1, 0x48D13105) && f[2] == 0x9421FF70 && f[3] == 0x3B430014 && f[4] == 0x7C7C1B78 && f[5] == 0x7F43D378)
	{
		PatchInJump(f, (DWORD)&FH2_AiBlockHook, FALSE);
		FH2_FlushCode(f, 16);
		g_FH2AiBlockInstalled = TRUE;
		FH2_Log("v1.0.64 AI: RemoveAllLocalAIPlayers (825ECE68) hooked: skipped only while hosting a launching Pro lobby (AiKeep).");
	}
	else
		FH2_Log("v1.0.64 AI: block hook SKIPPED (found %08X %08X %08X %08X %08X %08X).", f[0], f[1], f[2], f[3], f[4], f[5]);
}


// v1.0.65: the v1.0.64 log showed RemoveAllLocalAIPlayers is NOT what removes the AI at race start.  New suspect: CLobby::KickGamePlayersNotInGame (retail 829E6590,
// run by the game state CKickFailedLoadPlayers) calls CLobby::KickPlayer (retail 829E3F08) for every game player whose status byte is not 4 - an AI driver may never
// get status 4.  Two hooks, both noted into a small ring buffer that the poll worker writes to the log:
//   * KickPlayer (829E3F08): noted, and SKIPPED for an AI driver while this console hosts a launching/racing Pro lobby (needs AiKeep = true).
//   * CLobby::OnRemovePlayer (829EC798): only noted (who calls it, is the player an AI) - tells us the real remover if KickPlayer is not it.
static volatile DWORD g_FH2KickN = 0, g_FH2KickSkipped = 0;
static DWORD g_FH2KickRec[96][4];
static DWORD g_FH2KickChain[96][20];
static BOOL g_FH2KickInstalled = FALSE;
DWORD FH2_KickNote(DWORD which, DWORD lr, DWORD pl, DWORD flag, DWORD sp)
{
	DWORD n = g_FH2KickN;
	DWORD con = *(volatile DWORD*)0x8344DA70;
	DWORD t28 = 0xFFFF, t2c = 0xFFFF, host = 0, cnt = 0, skip = 0, isAI = 0xFF, status = 0xFF;
	if (con >= 0x10000 && con < 0x9FFFF000 && MmIsAddressValid((PVOID)(con + 0x160)))
	{
		t28 = *(volatile DWORD*)(con + 0x28); t2c = *(volatile DWORD*)(con + 0x2C); host = *(volatile BYTE*)(con + 0x158); cnt = *(volatile DWORD*)(con + 0x10C);
	}
	if (pl >= 0x10000 && pl < 0x9FFFF000 && MmIsAddressValid((PVOID)pl))
	{
		DWORD vt = *(volatile DWORD*)pl;
		if (vt >= 0x10000 && vt < 0x9FFFF000 && MmIsAddressValid((PVOID)(vt + 0x74)))
		{
			DWORD fn = *(volatile DWORD*)(vt + 0x70);
			if (fn >= 0x82000000 && fn < 0x83800000 && (fn & 3) == 0)
			{
				DWORD d = ((DWORD(*)(DWORD))fn)(pl);   // same accessor the game itself calls first in both functions
				if (d >= 0x10000 && d < 0x9FFFF000 && MmIsAddressValid((PVOID)(d + 8)))
				{ status = *(volatile BYTE*)(d + 6); isAI = (*(volatile BYTE*)(d + 7) == 1) ? 1 : 0; }
			}
		}
	}
	if ((which == 1 || which == 3) && isAI == 1 && g_FH2AiKeep && t28 == 7 && (t2c == 5 || t2c == 6)) skip = 1;   // v1.0.71: host or guest
	if (which == 3 && isAI == 1 && n < 96)   // v1.0.66: who is calling RemovePlayer?  scan the stack for return addresses (same method as the dialog log)
	{
		DWORD found = 0;
		for (int k = 0; k < 20; ++k) g_FH2KickChain[n][k] = 0;
		for (DWORD a = sp; a < sp + 0x1000 && found < 20; a += 4)
		{
			if (!MmIsAddressValid((PVOID)a)) break;
			DWORD v = *(volatile DWORD*)a;
			if (v < 0x82000100 || v >= 0x83000000 || (v & 3)) continue;
			DWORD prev = *(volatile DWORD*)(v - 4);
			if ((prev & 0xFC000003) != 0x48000001 && prev != 0x4E800421) continue;
			g_FH2KickChain[n][found++] = v;
		}
	}
	if (n < 96) { g_FH2KickRec[n][0] = which | (skip << 8) | ((isAI & 0xFF) << 16) | ((status & 0xFF) << 24); g_FH2KickRec[n][1] = lr; g_FH2KickRec[n][2] = (t28 << 16) | ((t2c & 0xFF) << 8) | (host & 1); g_FH2KickRec[n][3] = cnt | (flag << 16); }
	g_FH2KickN = n + 1;
	if (skip) g_FH2KickSkipped = g_FH2KickSkipped + 1;
	return skip;
}
__declspec(naked) VOID FH2_KickHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x90(r1)
		stw     r3, 0x70(r1)
		stw     r4, 0x74(r1)
		stw     r5, 0x78(r1)
		stw     r12, 0x7C(r1)
		li      r3, 1
		mr      r4, r12
		lwz     r5, 0x74(r1)
		lwz     r6, 0x78(r1)
		addi    r7, r1, 0x90
		bl      FH2_KickNote
		cmplwi  cr6, r3, 0
		bne     cr6, kk_skip
		lwz     r3, 0x70(r1)
		lwz     r4, 0x74(r1)
		lwz     r5, 0x78(r1)
		lwz     r12, 0x7C(r1)
		addi    r1, r1, 0x90
		// the 4 instructions this hook replaced at 0x829E3F08: mflr r12 / bl 0x832FFF74 / stwu r1,-0x110(r1) / mr r30,r3   (r12 already holds LR)
		lis     r10, 0x832F
		ori     r10, r10, 0xFF74
		mtctr   r10
		bctrl
		stwu    r1, -0x110(r1)
		mr      r30, r3
		lis     r10, 0x829E
		ori     r10, r10, 0x3F18
		mtctr   r10
		bctr
kk_skip:
		lwz     r12, 0x7C(r1)
		mtlr    r12
		addi    r1, r1, 0x90
		blr
	}
}
__declspec(naked) VOID FH2_RemHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x90(r1)
		stw     r3, 0x70(r1)
		stw     r4, 0x74(r1)
		stw     r12, 0x7C(r1)
		li      r3, 2
		mr      r4, r12
		lwz     r5, 0x74(r1)
		li      r6, 0
		li      r7, 0
		bl      FH2_KickNote
		lwz     r3, 0x70(r1)
		lwz     r4, 0x74(r1)
		lwz     r12, 0x7C(r1)
		addi    r1, r1, 0x90
		// replaced at 0x829EC798: mflr r12 / bl 0x832FFF78 / stwu r1,-0x80(r1) / lwz r11,0(r4)
		lis     r10, 0x832F
		ori     r10, r10, 0xFF78
		mtctr   r10
		bctrl
		stwu    r1, -0x80(r1)
		lwz     r11, 0(r4)
		lis     r10, 0x829E
		ori     r10, r10, 0xC7A8
		mtctr   r10
		bctr
	}
}
__declspec(naked) VOID FH2_RemPlayerHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x90(r1)
		stw     r3, 0x70(r1)
		stw     r4, 0x74(r1)
		stw     r5, 0x78(r1)
		stw     r12, 0x7C(r1)
		li      r3, 3
		mr      r4, r12
		lwz     r5, 0x74(r1)
		lwz     r6, 0x78(r1)
		addi    r7, r1, 0x90
		bl      FH2_KickNote
		cmplwi  cr6, r3, 0
		bne     cr6, rp_skip
		lwz     r3, 0x70(r1)
		lwz     r4, 0x74(r1)
		lwz     r5, 0x78(r1)
		lwz     r12, 0x7C(r1)
		addi    r1, r1, 0x90
		// v1.0.67: the target is now 0x825EA678 (the real worker; 825ECF30 was never called).  Replaced there: mflr r12 / bl 0x832FFF70 / stwu r1,-0xE0(r1) / mr r28,r3
		lis     r10, 0x832F
		ori     r10, r10, 0xFF70
		mtctr   r10
		bctrl
		stwu    r1, -0xE0(r1)
		mr      r28, r3
		lis     r10, 0x825E
		ori     r10, r10, 0xA688
		mtctr   r10
		bctr
rp_skip:
		lwz     r12, 0x7C(r1)
		mtlr    r12
		addi    r1, r1, 0x90
		blr
	}
}
static VOID FH2_InstallKickHooks()
{
	if (!g_FH2AiKeep || g_FH2KickInstalled) return;
	DWORD* k = (DWORD*)0x829E3F08;
	DWORD* r = (DWORD*)0x829EC798;
	if (!MmIsAddressValid((PVOID)k) || !MmIsAddressValid((PVOID)(k + 7)) || !MmIsAddressValid((PVOID)r) || !MmIsAddressValid((PVOID)(r + 7))) { FH2_Log("v1.0.78 AI: kick hooks SKIPPED (address not valid)."); return; }
	if (k[0] == 0x7D8802A6 && FH2_PW(k + 1, 0x4891C069) && k[2] == 0x9421FEF0 && k[3] == 0x7C7E1B78 && k[4] == 0x7C9F2378 &&
	    r[0] == 0x7D8802A6 && FH2_PW(r + 1, 0x489137DD) && r[2] == 0x9421FF80 && r[3] == 0x81640000 && r[4] == 0x7C7E1B78)
	{
		PatchInJump(k, (DWORD)&FH2_KickHook, FALSE);
		PatchInJump(r, (DWORD)&FH2_RemHook, FALSE);
		FH2_FlushCode(k, 16); FH2_FlushCode(r, 16);
		g_FH2KickInstalled = TRUE;
		{   // v1.0.66: the player manager remove worker (retail 825EA678, called with this, IPlayer*, bool), the caller of OnRemovePlayer in the bots' removal
			DWORD* q = (DWORD*)0x825EA678;
			if (MmIsAddressValid((PVOID)q) && MmIsAddressValid((PVOID)(q + 7)) && q[0] == 0x7D8802A6 && FH2_PW(q + 1, 0x48D158F5) && q[2] == 0x9421FF20 && q[3] == 0x7C7C1B78 && q[4] == 0x7C9F2378)
			{
				PatchInJump(q, (DWORD)&FH2_RemPlayerHook, FALSE);
				FH2_FlushCode(q, 16);
				FH2_Log("v1.0.78 AI: RemovePlayer worker (825EA678) hooked: AI drivers are not removed while hosting a launching Pro lobby; the caller chain is logged.");
			}
			else
				FH2_Log("v1.0.78 AI: RemovePlayer hook SKIPPED (found %08X %08X %08X %08X %08X).", q[0], q[1], q[2], q[3], q[4]);
		}
		FH2_Log("v1.0.78 AI: KickPlayer (829E3F08) and OnRemovePlayer (829EC798) hooked (AiKeep): AI drivers are not kicked while hosting a launching Pro lobby.");
	}
	else
		FH2_Log("v1.0.78 AI: kick hooks SKIPPED (KickPlayer %08X %08X %08X %08X %08X / OnRemovePlayer %08X %08X %08X %08X %08X).", k[0], k[1], k[2], k[3], k[4], r[0], r[1], r[2], r[3], r[4]);
}

// v1.0.68: the v1.0.67 test kept the 5 bots (their cars were at the start line) but the race never went from the pre-race camera to "3, 2, 1, GO".
// Cause (from the game code): the state CWaitForAllPlayersToHaveLoadedToInGame waits until EVERY game player has status 4 ("in game");
// CLobby::AreAllPlayersInGame (retail 829E6400) counts them with the predicate "status == 4" (retail 829D20E0).  A human sends that status
// when its game has loaded - a bot is never told, it stays at status 3 for ever (log: status(+6)=3), and 2 minutes later the lobby kicked everyone.
// The predicate is replaced by this function (it is tiny: the game's version just tests status == 4).  For an AI driver, while this console hosts
// a launching/racing Pro lobby (type 7, state 5 or 6, AiKeep), the bot is set to status 4 and counted as in game.  Everything else is unchanged.
static volatile DWORD g_FH2InGameForced = 0;
static BOOL g_FH2InGameInstalled = FALSE;
static volatile DWORD g_FH2PredStat[2][8], g_FH2PredCalls = 0;   // v1.0.69: [0]=human [1]=AI, by status 0..7
DWORD FH2_InGamePred(DWORD d)
{
	if (d < 0x10000 || d >= 0x9FFFF000 || !MmIsAddressValid((PVOID)d) || !MmIsAddressValid((PVOID)(d + 8))) return 0;
	DWORD st = *(volatile BYTE*)(d + 6);
	g_FH2PredCalls = g_FH2PredCalls + 1;
	g_FH2PredStat[*(volatile BYTE*)(d + 7) == 1 ? 1 : 0][st & 7] = g_FH2PredStat[*(volatile BYTE*)(d + 7) == 1 ? 1 : 0][st & 7] + 1;
	if (st == 4) return 1;
	if (g_FH2AiKeep && *(volatile BYTE*)(d + 7) == 1)
	{
		DWORD con = *(volatile DWORD*)0x8344DA70;
		if (con >= 0x10000 && con < 0x9FFFF000 && MmIsAddressValid((PVOID)(con + 0x160)))
		{
			DWORD t28 = *(volatile DWORD*)(con + 0x28), t2c = *(volatile DWORD*)(con + 0x2C), host = *(volatile BYTE*)(con + 0x158);
			(void)t2c;   // v1.0.70: NOT limited to lobby state 5/6 - the lobby is back at state 4 by the time the race load reaches this wait (log of v1.0.69)
			(void)host;
			if (t28 == 7)   // v1.0.71: host or guest
			{
				*(volatile BYTE*)(d + 6) = 4;
				g_FH2InGameForced = g_FH2InGameForced + 1;
				return 1;
			}
		}
	}
	return 0;
}
static VOID FH2_InstallInGamePred()
{
	if (!g_FH2AiKeep || g_FH2InGameInstalled) return;
	DWORD* f = (DWORD*)0x829D20E0;
	if (!MmIsAddressValid((PVOID)f) || !MmIsAddressValid((PVOID)(f + 9))) { FH2_Log("v1.0.78 AI: in-game predicate hook SKIPPED (address not valid)."); return; }
	if (f[0] == 0x7D8802A6 && FH2_PW(f + 1, 0x4892DEA5) && f[2] == 0x9421FFA0 && f[3] == 0x4801D63D && f[4] == 0x546B063E && f[5] == 0x396BFFFC && f[6] == 0x7D6B0034 && f[7] == 0x5563DFFE)
	{
		PatchInJump(f, (DWORD)&FH2_InGamePred, FALSE);
		FH2_FlushCode(f, 16);
		g_FH2InGameInstalled = TRUE;
		FH2_Log("v1.0.78 AI: 'player is in game' test (829D20E0) replaced: a bot counts as in game while you host a launching Pro lobby (AiKeep).");
	}
	else
		FH2_Log("v1.0.78 AI: in-game predicate hook SKIPPED (found %08X %08X %08X %08X %08X %08X %08X %08X).", f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]);
}

// v1.0.69: the v1.0.68 test never called the changed "in game" test with a bot, so the stall is NOT (only) there.  To see where the race load waits,
// the game's generic state-machine "go to state X" routine (retail 82FDE620, 400 callers) is hooked: while this console hosts a launching Pro
// lobby every call is noted with its return address (= the state function that asked for the next state).  The poll worker logs them in order.
static volatile DWORD g_FH2TrailN = 0;
static DWORD g_FH2Trail[96][2];
static BOOL g_FH2TrailInstalled = FALSE;
VOID FH2_TrailNote(DWORD lr)
{
	if (!g_FH2AiKeep) return;
	DWORD con = *(volatile DWORD*)0x8344DA70;
	if (con < 0x10000 || con >= 0x9FFFF000 || !MmIsAddressValid((PVOID)(con + 0x160))) return;
	DWORD t28 = *(volatile DWORD*)(con + 0x28), t2c = *(volatile DWORD*)(con + 0x2C), host = *(volatile BYTE*)(con + 0x158);
	if (!(t28 == 7 && host && (t2c == 5 || t2c == 6))) return;
	DWORD n = g_FH2TrailN;
	if (n < 96) { g_FH2Trail[n][0] = GetTickCount(); g_FH2Trail[n][1] = lr; }
	g_FH2TrailN = n + 1;
}
__declspec(naked) VOID FH2_TrailHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x90(r1)
		stw     r3, 0x70(r1)
		stw     r4, 0x74(r1)
		stw     r12, 0x7C(r1)
		mr      r3, r12
		bl      FH2_TrailNote
		lwz     r3, 0x70(r1)
		lwz     r4, 0x74(r1)
		lwz     r12, 0x7C(r1)
		addi    r1, r1, 0x90
		// replaced at 0x82FDE620: mflr r12 / bl 0x832FFF88 / stwu r1,-0x60(r1) / lwz r11,8(r4)
		lis     r10, 0x832F
		ori     r10, r10, 0xFF88
		mtctr   r10
		bctrl
		stwu    r1, -0x60(r1)
		lwz     r11, 8(r4)
		lis     r10, 0x82FD
		ori     r10, r10, 0xE630
		mtctr   r10
		bctr
	}
}
static VOID FH2_InstallTrail()
{
	return;   // v1.0.70: off
	if (!g_FH2AiKeep || g_FH2TrailInstalled) return;
	DWORD* f = (DWORD*)0x82FDE620;
	if (!MmIsAddressValid((PVOID)f) || !MmIsAddressValid((PVOID)(f + 7))) { FH2_Log("v1.0.78 AI: state trail hook SKIPPED (address not valid)."); return; }
	if (f[0] == 0x7D8802A6 && FH2_PW(f + 1, 0x48321965) && f[2] == 0x9421FFA0 && f[3] == 0x81640008 && f[4] == 0x7C671B78)
	{
		PatchInJump(f, (DWORD)&FH2_TrailHook, FALSE);
		FH2_FlushCode(f, 16);
		g_FH2TrailInstalled = TRUE;
		FH2_Log("v1.0.78 AI: state-change trail hooked (82FDE620): logged only while hosting a launching Pro lobby.");
	}
	else
		FH2_Log("v1.0.78 AI: state trail hook SKIPPED (found %08X %08X %08X %08X %08X).", f[0], f[1], f[2], f[3], f[4]);
}

// v1.0.71: the standings screen between events waited about a minute ("waiting for players").  The state that runs there, "wait for all players ready
// to return to the lobby" (retail 829E6470), counts the game players with the test "status is neither 3 nor 4" (retail 829D2110).  Nobody tells the
// bots to leave status 4, so the wait only ends by its time-out.  The test is replaced: while you are in a Pro lobby a bot counts as ready.
// Everyone else: identical to the game's test.
static volatile DWORD g_FH2ReadyForced = 0, g_FH2ReadyCalls = 0;
static BOOL g_FH2ReadyInstalled = FALSE;
DWORD FH2_ReadyPred(DWORD d)
{
	if (d < 0x10000 || d >= 0x9FFFF000 || !MmIsAddressValid((PVOID)d) || !MmIsAddressValid((PVOID)(d + 8))) return 0;
	DWORD st = *(volatile BYTE*)(d + 6);
	g_FH2ReadyCalls = g_FH2ReadyCalls + 1;
	if (g_FH2AiKeep && *(volatile BYTE*)(d + 7) == 1)
	{
		DWORD con = *(volatile DWORD*)0x8344DA70;
		if (con >= 0x10000 && con < 0x9FFFF000 && MmIsAddressValid((PVOID)(con + 0x160)) && *(volatile DWORD*)(con + 0x28) == 7)
		{
			g_FH2ReadyForced = g_FH2ReadyForced + 1;
			return 1;
		}
	}
	return (st != 4 && st != 3) ? 1 : 0;
}
static VOID FH2_InstallReadyPred()
{
	if (!g_FH2AiKeep || g_FH2ReadyInstalled) return;
	DWORD* f = (DWORD*)0x829D2110;
	if (!MmIsAddressValid((PVOID)f) || !MmIsAddressValid((PVOID)(f + 9))) { FH2_Log("v1.0.78 AI: ready-to-return test hook SKIPPED (address not valid)."); return; }
	if (f[0] == 0x7D8802A6 && f[3] == 0x9421FFA0 && f[4] == 0x7C7F1B78 && f[6] == 0x546B063E && f[7] == 0x2B0B0004)
	{
		PatchInJump(f, (DWORD)&FH2_ReadyPred, FALSE);
		FH2_FlushCode(f, 16);
		g_FH2ReadyInstalled = TRUE;
		FH2_Log("v1.0.78 AI: 'ready to return to the lobby' test (829D2110) replaced: a bot counts as ready while you are in a Pro lobby (AiKeep).");
	}
	else
		FH2_Log("v1.0.78 AI: ready-to-return test hook SKIPPED (found %08X %08X %08X %08X %08X %08X %08X %08X).", f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]);
}

// v1.0.72 DIAGNOSTIC (collision with the bots): the game sets every car's collision behaviour in CCarCollidableSettings::SetCollisionType (retail 82509C50;
// mode 0 default, 1 on, 2 off, 3 rally ghosts, 4 ghosts, 5 real ghosts) and marks ghost cars with SetGhost (82512930).  Both are only NOTED here (no change):
// the car (= settings - 4), the mode, the caller and the Pro lobby state, so the log shows which mode the bot cars get compared with yours.
static volatile DWORD g_FH2CollN = 0;
static DWORD g_FH2CollRec[120][4];
static BOOL g_FH2CollInstalled = FALSE;
VOID FH2_CollNote(DWORD which, DWORD lr, DWORD settings, DWORD mode)
{
	DWORD n = g_FH2CollN;
	DWORD con = *(volatile DWORD*)0x8344DA70, t28 = 0xFFFF, t2c = 0xFFFF;
	if (con >= 0x10000 && con < 0x9FFFF000 && MmIsAddressValid((PVOID)(con + 0x160))) { t28 = *(volatile DWORD*)(con + 0x28); t2c = *(volatile DWORD*)(con + 0x2C); }
	if (n < 120)
	{
		DWORD flags = 0;
		if (settings >= 0x10000 && settings < 0x9FFFF000 && MmIsAddressValid((PVOID)settings)) flags = *(volatile DWORD*)(settings + 4);   // the collidable flag word
		g_FH2CollRec[n][0] = which | ((mode & 0xFF) << 8) | ((t28 & 0xFF) << 16) | ((t2c & 0xFF) << 24);
		g_FH2CollRec[n][1] = lr; g_FH2CollRec[n][2] = settings; g_FH2CollRec[n][3] = flags;
	}
	g_FH2CollN = n + 1;
}
__declspec(naked) VOID FH2_CollModeHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x90(r1)
		stw     r3, 0x70(r1)
		stw     r4, 0x74(r1)
		stw     r12, 0x7C(r1)
		li      r3, 1
		mr      r4, r12
		lwz     r5, 0x70(r1)
		lwz     r6, 0x74(r1)
		bl      FH2_CollNote
		lwz     r3, 0x70(r1)
		lwz     r4, 0x74(r1)
		lwz     r12, 0x7C(r1)
		addi    r1, r1, 0x90
		// replaced at 0x82509C50: mflr r12 / bl 0x832FFF88 / std r31,-0x10(r1) / stwu r1,-0x60(r1)
		lis     r10, 0x832F
		ori     r10, r10, 0xFF88
		mtctr   r10
		bctrl
		std     r31, -0x10(r1)
		stwu    r1, -0x60(r1)
		lis     r10, 0x8250
		ori     r10, r10, 0x9C60
		mtctr   r10
		bctr
	}
}
__declspec(naked) VOID FH2_CollGhostHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x90(r1)
		stw     r3, 0x70(r1)
		stw     r4, 0x74(r1)
		stw     r12, 0x7C(r1)
		li      r3, 2
		mr      r4, r12
		lwz     r5, 0x70(r1)
		li      r6, 0
		bl      FH2_CollNote
		lwz     r3, 0x70(r1)
		lwz     r4, 0x74(r1)
		lwz     r12, 0x7C(r1)
		addi    r1, r1, 0x90
		// replaced at 0x82512930: mflr r12 / bl 0x832FFF88 / std r31,-0x10(r1) / stwu r1,-0x60(r1)
		lis     r10, 0x832F
		ori     r10, r10, 0xFF88
		mtctr   r10
		bctrl
		std     r31, -0x10(r1)
		stwu    r1, -0x60(r1)
		lis     r10, 0x8251
		ori     r10, r10, 0x2940
		mtctr   r10
		bctr
	}
}
static VOID FH2_InstallCollHooks()
{
	if (!g_FH2AiKeep || g_FH2CollInstalled) return;
	DWORD* a = (DWORD*)0x82509C50;
	DWORD* b = (DWORD*)0x82512930;
	if (!MmIsAddressValid((PVOID)a) || !MmIsAddressValid((PVOID)(a + 7)) || !MmIsAddressValid((PVOID)b) || !MmIsAddressValid((PVOID)(b + 7))) { FH2_Log("v1.0.78 AI: collision hooks SKIPPED (address not valid)."); return; }
	if (a[0] == 0x7D8802A6 && a[2] == 0xFBE1FFF0 && a[3] == 0x9421FFA0 && a[4] == 0x548B063E && a[5] == 0x7C7F1B78 &&
	    b[0] == 0x7D8802A6 && b[2] == 0xFBE1FFF0 && b[3] == 0x9421FFA0 && b[4] == 0x81630004)
	{
		PatchInJump(a, (DWORD)&FH2_CollModeHook, FALSE);
		PatchInJump(b, (DWORD)&FH2_CollGhostHook, FALSE);
		FH2_FlushCode(a, 16); FH2_FlushCode(b, 16);
		g_FH2CollInstalled = TRUE;
		FH2_Log("v1.0.78 AI: collision-mode logging hooked (SetCollisionType 82509C50, SetGhost 82512930), no change of behaviour.");
	}
	else
		FH2_Log("v1.0.78 AI: collision hooks SKIPPED (found %08X %08X %08X %08X %08X %08X / %08X %08X %08X %08X %08X).", a[0], a[1], a[2], a[3], a[4], a[5], b[0], b[1], b[2], b[3], b[4]);
}

// v1.0.74: BOT COLLISION.  v1.0.73 showed that after the race starts the 5 bot cars (and not yours) have bit 0x2000 set in their collision flag word
// (the game's own "IsTeleporting" flag, retail 824FB2C0 tests it; while a car is "teleporting" it does not collide) and car+0x14 = 1.
// The game's per-frame car update asks 82509288(car): "does this car need the teleport state?" (= the lobby is online AND the car's controller, car+0x2D90,
// virtual function 0x454, says yes).  For a bot that is "yes" on every frame, so the car is put into the teleporting state and stays there for the whole race.
// 82509288 is replaced here by the same test, but while a Pro lobby (type 7) exists the answer is "no" (AiKeep): the car is never put into the teleport
// state, and the game's own code (82531434 -> 825126C8) clears the flag on the bots that already have it.  Everything else is unchanged.
extern BOOL g_FH2NoBotCollision;
extern BOOL g_FH2AiKindFix;   // v1.0.102 (CoreHooks.cpp)
static volatile DWORD g_FH2TeleCalls = 0, g_FH2TeleCut = 0, g_FH2TeleHuman = 0;
static DWORD g_FH2TeleRec[16][4];
// v1.0.103: per-car counters of the teleport-state test: car, calls, original controller answered YES, controller, vtable, car+4, car+8 (read-only, for the log)
static DWORD g_FH2TeleCar[16][7];
static volatile DWORD g_FH2TeleCarN = 0;
// v1.0.109: movement statistics (read-only).  For every car the game asks about, the pose the game's own pose source gives (controller virtual +0x13C) is
// looked at on every call; every FH2_MWIN calls (~4 s) one summary record per car is queued and written slowly by the notes function.
#define FH2_MWIN 240
#define FH2_MCARS 16
#define FH2_MQ 64
struct FH2MoveCar { DWORD car; DWORD calls, changes; DWORD t0, tLast, tChange, maxUnch, maxGap; DWORD p[3]; BYTE ai, has; float dist, stepMax; DWORD lastSp, setW, jumps, jumpsSet; DWORD chgL[3], jmpL[3]; };
static FH2MoveCar g_FH2Mv[FH2_MCARS];
struct FH2MoveRec { DWORD car, win, calls, changes, span, maxUnch, maxGap; int dist, speed, stepMax; DWORD ai; DWORD kind, k98, drv, drvvt, fn9c; DWORD setW, jumps, jumpsSet, skip, expOn, lr[3], lrn[3]; DWORD chgL[3], jmpL[3]; };
static FH2MoveRec g_FH2MvQ[FH2_MQ];
static volatile DWORD g_FH2MvHead = 0, g_FH2MvTail = 0;
static volatile DWORD g_FH2MvWin = 0, g_FH2MvReset = 0;
static volatile DWORD g_FH2PoseDumped = 0;
static volatile DWORD g_FH2TeleRecN = 0;
static BOOL g_FH2TeleInstalled = FALSE;

extern BOOL g_FH2AiSnapFix;   // v1.0.112 (CoreHooks.cpp)
// v1.0.112: POSE WRITES.  The controller (CCarDynamics, vtable 82003D0C) has a virtual +0x140 = 82EB41D0 that WRITES the car's position (the +0x13C twin reads it).
// The v1.0.111 result says half of the AI cars on each console have a jumpy position, and the jumps are 4-5 frames long.  If the jumps are position writes
// (network correction), this hook shows it: for every controller it counts the writes and remembers the 3 most frequent callers (return addresses).
// The hook replaces the vtable slot (82003E4C), not the function, so the game's own code is untouched and is simply jumped to afterwards.
// EXPERIMENT (ini AiSnapFix = true): for AI cars whose driver kind is 3 (the jumpy ones) a write that follows the previous write of that controller within
// ~6 frames is skipped, during the odd pairs of 4-second windows (2,3  6,7  10,11 ...).  The log line of every window says exp=1 when the experiment was on.
#define FH2_SPN 32
struct FH2SpEnt { DWORD ctl, car, n, lastTick, skip, k3; DWORD lr[3], lrn[3]; };
static FH2SpEnt g_FH2Sp[FH2_SPN];
static BOOL g_FH2SpInstalled = FALSE;
static FH2SpEnt* FH2_SpFind(DWORD ctl, BOOL create)
{
	for (int i = 0; i < FH2_SPN; ++i) if (g_FH2Sp[i].ctl == ctl) return &g_FH2Sp[i];
	if (!create) return 0;
	for (int i = 0; i < FH2_SPN; ++i)
		if (g_FH2Sp[i].ctl == 0)
		{
			FH2SpEnt* e = &g_FH2Sp[i];
			e->car = 0; e->n = 0; e->lastTick = 0; e->skip = 0; e->k3 = 0;
			for (int k = 0; k < 3; ++k) { e->lr[k] = 0; e->lrn[k] = 0; }
			e->ctl = ctl;
			return e;
		}
	return 0;
}
DWORD FH2_SetPoseNote(DWORD lr, DWORD ctl)
{
	FH2SpEnt* e = FH2_SpFind(ctl, FALSE);   // only controllers the movement sampling has registered (the 8 race cars), not traffic
	if (!e) return 0;
	e->n = e->n + 1;
	int k = 0;
	for (; k < 3; ++k) if (e->lr[k] == lr) break;
	if (k < 3) e->lrn[k] = e->lrn[k] + 1;
	else for (k = 0; k < 3; ++k) if (e->lr[k] == 0) { e->lr[k] = lr; e->lrn[k] = 1; break; }
	DWORD now = g_FH2TeleCalls, skip = 0;
	if (g_FH2AiSnapFix && e->k3 && ((g_FH2MvWin >> 1) & 1) && (DWORD)(now - e->lastTick) < 96) { e->skip = e->skip + 1; skip = 1; }
	e->lastTick = now;
	return skip;
}
__declspec(naked) VOID FH2_SetPoseHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0xA0(r1)
		stw     r3, 0x70(r1)
		stw     r4, 0x74(r1)
		stw     r5, 0x78(r1)
		stw     r6, 0x7C(r1)
		stw     r7, 0x80(r1)
		stw     r8, 0x84(r1)
		stw     r9, 0x88(r1)
		stw     r10, 0x8C(r1)
		stw     r12, 0x90(r1)
		mr      r4, r3
		mr      r3, r12
		bl      FH2_SetPoseNote
		mr      r11, r3
		lwz     r3, 0x70(r1)
		lwz     r4, 0x74(r1)
		lwz     r5, 0x78(r1)
		lwz     r6, 0x7C(r1)
		lwz     r7, 0x80(r1)
		lwz     r8, 0x84(r1)
		lwz     r9, 0x88(r1)
		lwz     r10, 0x8C(r1)
		lwz     r12, 0x90(r1)
		addi    r1, r1, 0xA0
		mtlr    r12
		cmplwi  cr6, r11, 0
		bne     cr6, skipwrite
		lis     r11, 0x82EB
		ori     r11, r11, 0x41D0
		mtctr   r11
		bctr
skipwrite:
		blr
	}
}
static VOID FH2_InstallSetPose()
{
	if (g_FH2SpInstalled) return;
	DWORD* slot = (DWORD*)0x82003E4C;   // CCarDynamics vtable 82003D0C + 0x140
	if (!MmIsAddressValid((PVOID)slot) || !MmIsAddressValid((PVOID)0x82EB41D0)) { FH2_Log("v1.0.112 AI: pose-write hook SKIPPED (address not valid)."); return; }
	if (*slot == 0x82EB41D0)
	{
		*slot = (DWORD)&FH2_SetPoseHook;
		FH2_FlushCode(slot, 4);
		g_FH2SpInstalled = TRUE;
		FH2_Log("v1.0.112 AI: pose-write hook installed (CCarDynamics vtable slot +0x140): writes per controller and their callers are logged (SETPOSE)%s.", g_FH2AiSnapFix ? "; AiSnapFix experiment is ON (8 s on / 8 s off)" : "");
	}
	else
		FH2_Log("v1.0.112 AI: pose-write hook SKIPPED (slot holds %08X).", *slot);
}


// v1.0.113: REMOTE-CAR PLAYBACK BUFFER.  The jumpy AI cars are driven by the game's remote-car routine (8250AB88, called every frame; it is the caller 8250AE94 seen in
// the v1.0.112 log, 120 position writes per 4 s).  Each time a car-state sample arrives from the other console, 8250A798 stamps it with
//     allowance = (peer virtual +0x60) + (clock object 82E80748, virtual +0x14) + (peer virtual +0x34) / 2        (milliseconds, capped at 650)
// and the car is played back that far behind (the buffer).  When the next sample is not there in time the routine extrapolates and the car then snaps
// when the sample arrives = the jump.  This hook sits on 8250A860 (the add that forms the allowance) and
//   1. records for every remote car how often samples arrive, their time steps, the allowance and the age of the sample, plus the peer object and its values,
//   2. (ini AiBufFix = true) adds 0 / 120 / 300 ms to the allowance in 8-second blocks so ONE race shows whether a bigger buffer removes the jumps.
#define FH2_SAN 16
struct FH2SampEnt { DWORD net, car, cnt, lastTs, dtMin, dtMax, dtSum, alMin, alMax, ageMin, ageMax, extra, tooOld; };
struct FH2SampRec { DWORD car, net, cnt, dtMin, dtAvg, dtMax, alMin, alMax, ageMin, ageMax, extra, tooOld, peer, pvt, f34, f54, f60, f50, v34, v54, v60; };
static FH2SampEnt g_FH2Sa[FH2_SAN];
static FH2SampRec g_FH2SaQ[32];
static volatile DWORD g_FH2SaHead = 0, g_FH2SaTail = 0;
static volatile DWORD g_FH2BufLevel = 0, g_FH2BufT0 = 0;
extern BOOL g_FH2AiBufFix;
static BOOL g_FH2SaInstalled = FALSE;
static DWORD FH2_SafeVfn(DWORD obj, DWORD off, DWORD* fnOut)
{
	*fnOut = 0;
	if (obj < 0x10000 || obj >= 0x9FFFF000 || !MmIsAddressValid((PVOID)obj)) return 0xFFFFFFFF;
	DWORD vt = *(volatile DWORD*)obj;
	if (vt < 0x82000000 || vt >= 0x83700000 || !MmIsAddressValid((PVOID)(vt + off))) return 0xFFFFFFFF;
	DWORD fn = *(volatile DWORD*)(vt + off);
	*fnOut = fn;
	if (fn < 0x82000000 || fn >= 0x83700000) return 0xFFFFFFFF;
	return ((DWORD(*)(DWORD))fn)(obj);
}
DWORD FH2_AllowNote(DWORD sum, DWORD net, DWORD ts, DWORD peerNow, DWORD age)
{
	DWORD extra = 0;
	if (g_FH2AiBufFix) { DWORD l = g_FH2BufLevel; extra = (l == 1) ? 120 : (l == 2) ? 300 : 0; }
	if (net >= 0x10000 && net < 0x9FFFF000 && MmIsAddressValid((PVOID)(net + 0x10)))
	{
		FH2SampEnt* e = 0;
		for (int i = 0; i < FH2_SAN; ++i) if (g_FH2Sa[i].net == net) { e = &g_FH2Sa[i]; break; }
		if (!e) for (int i = 0; i < FH2_SAN; ++i) if (g_FH2Sa[i].net == 0)
		{
			e = &g_FH2Sa[i]; e->net = net; e->car = *(volatile DWORD*)net; e->cnt = 0; e->lastTs = 0; e->dtMin = 0xFFFFFFFF; e->dtMax = 0; e->dtSum = 0;
			e->alMin = 0xFFFFFFFF; e->alMax = 0; e->ageMin = 0x7FFFFFFF; e->ageMax = 0x80000000; e->tooOld = 0; break;
		}
		if (e)
		{
			if (e->cnt > 0) { DWORD dt = ts - e->lastTs; if (dt < e->dtMin) e->dtMin = dt; if (dt > e->dtMax) e->dtMax = dt; e->dtSum += dt; }
			e->lastTs = ts; e->cnt = e->cnt + 1; e->extra = extra;
			if (sum < e->alMin) e->alMin = sum; if (sum > e->alMax) e->alMax = sum;
			if ((int)age < (int)e->ageMin) e->ageMin = age; if ((int)age > (int)e->ageMax) e->ageMax = age;
			if ((int)age >= (int)sum) e->tooOld = e->tooOld + 1;
			if (e->cnt >= 60)
			{
				DWORD h = g_FH2SaHead;
				if (h - g_FH2SaTail < 32)
				{
					FH2SampRec* r = &g_FH2SaQ[h % 32];
					r->car = e->car; r->net = net; r->cnt = e->cnt; r->dtMin = e->dtMin; r->dtMax = e->dtMax; r->dtAvg = e->cnt > 1 ? e->dtSum / (e->cnt - 1) : 0;
					r->alMin = e->alMin; r->alMax = e->alMax; r->ageMin = e->ageMin; r->ageMax = e->ageMax; r->extra = extra; r->tooOld = e->tooOld;
					DWORD holder = *(volatile DWORD*)(net + 8), fnA;
					r->peer = (holder ? FH2_SafeVfn(holder, 0x48, &fnA) : 0xFFFFFFFF);
					r->pvt = (r->peer >= 0x10000 && r->peer < 0x9FFFF000 && MmIsAddressValid((PVOID)r->peer)) ? *(volatile DWORD*)r->peer : 0;
					r->v34 = FH2_SafeVfn(r->peer, 0x34, &r->f34); r->v54 = FH2_SafeVfn(r->peer, 0x54, &r->f54); r->v60 = FH2_SafeVfn(r->peer, 0x60, &r->f60);
					{ DWORD dummy; r->f50 = 0; if (r->pvt >= 0x82000000 && r->pvt < 0x83700000 && MmIsAddressValid((PVOID)(r->pvt + 0x54))) r->f50 = *(volatile DWORD*)(r->pvt + 0x50); (void)dummy; }
					g_FH2SaHead = h + 1;
				}
				e->cnt = 0; e->dtMin = 0xFFFFFFFF; e->dtMax = 0; e->dtSum = 0; e->alMin = 0xFFFFFFFF; e->alMax = 0; e->ageMin = 0x7FFFFFFF; e->ageMax = 0x80000000; e->tooOld = 0;
			}
		}
	}
	DWORD r = sum + extra;
	return r;
}
__declspec(naked) VOID FH2_AllowHook()
{
	__asm
	{
		add     r3, r3, r26          // sum = peer vt+0x60 + (r26 = clock + peer vt+0x34 / 2)   (the instruction add r11,r3,r26 this hook replaces)
		mr      r4, r31              // net object
		mr      r5, r28              // sample time
		mr      r6, r27              // peer time
		subf    r7, r27, r28         // age = sample time - peer time (what the game computes next into r29)
		bl      FH2_AllowNote
		mr      r11, r3
		stw     r11, 0x50(r1)
		cmpwi   cr6, r11, 0x28A
		ble     cr6, allow_small
		lis     r11, 0x8250
		ori     r11, r11, 0xA870
		mtctr   r11
		bctr
allow_small:
		lis     r11, 0x8250
		ori     r11, r11, 0xA87C
		mtctr   r11
		bctr
	}
}
static VOID FH2_InstallAllow()
{
	if (g_FH2SaInstalled) return;
	DWORD* f = (DWORD*)0x8250A860;
	if (!MmIsAddressValid((PVOID)f) || !MmIsAddressValid((PVOID)(f + 4))) { FH2_Log("v1.0.113 AI: playback-buffer hook SKIPPED (address not valid)."); return; }
	if (f[0] == 0x7D63D214 && f[1] == 0x91610050 && f[2] == 0x2F0B028A && f[3] == 0x40990010)
	{
		PatchInJump(f, (DWORD)&FH2_AllowHook, FALSE);
		FH2_FlushCode(f, 16);
		g_FH2SaInstalled = TRUE;
		FH2_Log("v1.0.113 AI: remote-car playback buffer (8250A860) hooked: SAMPLE lines log the sample rate and allowance%s.", g_FH2AiBufFix ? "; AiBufFix experiment is ON (8 s normal / 8 s +120 ms / 8 s +300 ms)" : "");
	}
	else
		FH2_Log("v1.0.113 AI: playback-buffer hook SKIPPED (found %08X %08X %08X %08X).", f[0], f[1], f[2], f[3]);
}


// v1.0.114: CAR-STATE MESSAGES.  825137A8 is the handler for a car-state message that arrived for a car (r3 = the car's network object, r4 = the message; the
// timestamp is at message+0x120).  It ignores the message when byte net+0xC is 0, and gives the sample to 8250A798 (which drops it when the peer object is missing or the
// time stamp is not newer).  v1.0.113 showed that the human's car goes through 8250A798 about 15 times a second but the 3 jumpy AI cars almost never do.  This hook counts,
// per network object and 4 seconds, how many messages arrive and why they would not be used (MSG lines).
// EXPERIMENT (ini AiMsgFix = true): in the 8-second blocks with level 1 (second block of every 24 s) a jumpy AI car whose byte net+0xC is 0 gets it set to 1 before the message is handled.
extern BOOL g_FH2AiMsgFix;
#define FH2_MSN 16
struct FH2MsgEnt { DWORD net, car, start, calls, c0, e0, peerNull, f84, notNewer, lastTs, dtSum, dtMax, forced; };
struct FH2MsgRec { DWORD net, car, kind, calls, c0, e0, peerNull, f84, notNewer, dtAvg, dtMax, forced, st318, c32c, b0d, lvl; };
static FH2MsgEnt g_FH2Ms[FH2_MSN];
static FH2MsgRec g_FH2MsQ[32];
static volatile DWORD g_FH2MsHead = 0, g_FH2MsTail = 0;
static BOOL g_FH2MsgInstalled = FALSE;
VOID FH2_CarMsgNote(DWORD net, DWORD msg)
{
	if (net < 0x10000 || net >= 0x9FFFF000 || !MmIsAddressValid((PVOID)(net + 0x330)) || msg < 0x10000 || msg >= 0x9FFFF000 || !MmIsAddressValid((PVOID)(msg + 0x124))) return;
	FH2MsgEnt* e = 0;
	for (int i = 0; i < FH2_MSN; ++i) if (g_FH2Ms[i].net == net) { e = &g_FH2Ms[i]; break; }
	if (!e) for (int i = 0; i < FH2_MSN; ++i) if (g_FH2Ms[i].net == 0)
	{
		e = &g_FH2Ms[i]; e->net = net; e->car = *(volatile DWORD*)net; e->start = g_FH2TeleCalls; e->calls = e->c0 = e->e0 = e->peerNull = e->f84 = e->notNewer = e->dtSum = e->dtMax = e->forced = 0; e->lastTs = 0; break;
	}
	if (!e) return;
	DWORD car = *(volatile DWORD*)net;
	DWORD kind = (car >= 0x10000 && car < 0x9FFFF000 && MmIsAddressValid((PVOID)(car + 0x2DD4))) ? *(volatile DWORD*)(car + 0x2DD0) : 0xFFFFFFFF;
	if (g_FH2AiMsgFix && kind == 3 && g_FH2BufLevel == 1 && *(volatile BYTE*)(net + 0xC) == 0) { *(volatile BYTE*)(net + 0xC) = 1; e->forced = e->forced + 1; }
	DWORD ts = *(volatile DWORD*)(msg + 0x120);
	e->calls = e->calls + 1;
	if (*(volatile BYTE*)(net + 0xC) == 0) e->c0 = e->c0 + 1;
	if (*(volatile BYTE*)(net + 0xE) != 0) e->e0 = e->e0 + 1;
	if (*(volatile DWORD*)(msg + 0x84) != 0) e->f84 = e->f84 + 1;
	if ((int)(ts - *(volatile DWORD*)(net + 0x27C)) <= 0) e->notNewer = e->notNewer + 1;
	{
		DWORD holder = *(volatile DWORD*)(net + 8), fnA;
		DWORD peer = holder ? FH2_SafeVfn(holder, 0x48, &fnA) : 0;
		if (peer == 0 || peer == 0xFFFFFFFF) e->peerNull = e->peerNull + 1;
	}
	if (e->lastTs) { DWORD dt = ts - e->lastTs; e->dtSum += dt; if (dt > e->dtMax) e->dtMax = dt; }
	e->lastTs = ts;
	if ((DWORD)(g_FH2TeleCalls - e->start) >= 1900)
	{
		DWORD h = g_FH2MsHead;
		if (h - g_FH2MsTail < 32)
		{
			FH2MsgRec* r = &g_FH2MsQ[h % 32];
			r->net = net; r->car = car; r->kind = kind; r->calls = e->calls; r->c0 = e->c0; r->e0 = e->e0; r->peerNull = e->peerNull; r->f84 = e->f84; r->notNewer = e->notNewer;
			r->dtAvg = e->calls > 1 ? e->dtSum / (e->calls - 1) : 0; r->dtMax = e->dtMax; r->forced = e->forced;
			r->st318 = *(volatile DWORD*)(net + 0x318); r->c32c = *(volatile DWORD*)(net + 0x32C); r->b0d = *(volatile BYTE*)(net + 0xD); r->lvl = g_FH2BufLevel;
			g_FH2MsHead = h + 1;
		}
		e->start = g_FH2TeleCalls; e->calls = e->c0 = e->e0 = e->peerNull = e->f84 = e->notNewer = e->dtSum = e->dtMax = e->forced = 0; e->lastTs = 0;
	}
}
__declspec(naked) VOID FH2_CarMsgHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0xA0(r1)
		stw     r3, 0x70(r1)
		stw     r4, 0x74(r1)
		stw     r5, 0x78(r1)
		stw     r12, 0x90(r1)
		bl      FH2_CarMsgNote
		lwz     r3, 0x70(r1)
		lwz     r4, 0x74(r1)
		lwz     r5, 0x78(r1)
		lwz     r12, 0x90(r1)
		addi    r1, r1, 0xA0
		// the four replaced instructions:  mflr r12 (done above) / bl 832FFF88 / std r30,-0x18(r1) / std r31,-0x10(r1)
		lis     r11, 0x832F
		ori     r11, r11, 0xFF88
		mtctr   r11
		bctrl
		std     r30, -0x18(r1)
		std     r31, -0x10(r1)
		lis     r11, 0x8251
		ori     r11, r11, 0x37B8
		mtctr   r11
		bctr
	}
}
static VOID FH2_InstallMsg()
{
	if (g_FH2MsgInstalled) return;
	DWORD* f = (DWORD*)0x825137A8;
	if (!MmIsAddressValid((PVOID)f) || !MmIsAddressValid((PVOID)(f + 5))) { FH2_Log("v1.0.114 AI: car-state message hook SKIPPED (address not valid)."); return; }
	if (f[0] == 0x7D8802A6 && f[2] == 0xFBC1FFE8 && f[3] == 0xFBE1FFF0 && f[4] == 0x9421FE30)
	{
		PatchInJump(f, (DWORD)&FH2_CarMsgHook, FALSE);
		FH2_FlushCode(f, 16);
		g_FH2MsgInstalled = TRUE;
		FH2_Log("v1.0.114 AI: car-state message handler (825137A8) hooked: MSG lines count the messages per car%s.", g_FH2AiMsgFix ? "; AiMsgFix experiment is ON (second 8 s block of every 24 s)" : "");
	}
	else
		FH2_Log("v1.0.114 AI: car-state message hook SKIPPED (found %08X %08X %08X %08X %08X).", f[0], f[1], f[2], f[3], f[4]);
}

DWORD FH2_TeleportPred(DWORD car)
{
	DWORD con = *(volatile DWORD*)0x8344DA70;
	if (con < 0x10000 || con >= 0x9FFFF000) return 0;   // the game's own test returns 0 when there is no lobby object
	g_FH2TeleCalls = g_FH2TeleCalls + 1;
	DWORD ok = ((DWORD(*)(DWORD))0x829D2F30)(con) & 0xFF;   // same test the game makes first
	if (!ok) return 0;
	if (g_FH2AiKeep && !g_FH2NoBotCollision && MmIsAddressValid((PVOID)(con + 0x2C)) && *(volatile DWORD*)(con + 0x28) == 7)
	{   // v1.0.103: in a Pro lobby the answer is always "no" (see below), so the controller is only asked while the race scene runs (game flow state 0x18):
		// while the game builds or tears down the cars (loading, between events) a stale controller pointer is never touched.
		DWORD gp = *(volatile DWORD*)0x8342BA58;
		if (gp < 0x10000 || gp >= 0x9FFFF000 || !MmIsAddressValid((PVOID)gp) || *(volatile DWORD*)gp != 0x18) return 0;
	}
	if (car < 0x10000 || car >= 0x9FFFF000 || !MmIsAddressValid((PVOID)(car + 0x2D94))) return 0;
	DWORD ctl = *(volatile DWORD*)(car + 0x2D90);
	if (ctl < 0x10000 || ctl >= 0x9FFFF000 || !MmIsAddressValid((PVOID)ctl)) return 0;
	DWORD vt = *(volatile DWORD*)ctl;
	if (vt < 0x10000 || vt >= 0x9FFFF000 || !MmIsAddressValid((PVOID)(vt + 0x458))) return 0;
	DWORD fn = *(volatile DWORD*)(vt + 0x454);
	if (fn < 0x82000000 || fn >= 0x83700000) return 0;
	DWORD r = ((DWORD(*)(DWORD))fn)(ctl);
	{   // v1.0.103: per-car statistics
		DWORD n = g_FH2TeleCarN, k = 0;
		for (; k < n && k < 16; ++k) if (g_FH2TeleCar[k][0] == car) break;
		if (k == n && n >= 16) { n = 0; g_FH2TeleCarN = 0; k = 0; }   // a new event built new cars: start the table again
		if (k == n && n < 16)
		{
			g_FH2TeleCar[n][0] = car; g_FH2TeleCar[n][1] = 0; g_FH2TeleCar[n][2] = 0; g_FH2TeleCar[n][3] = ctl; g_FH2TeleCar[n][4] = vt;
			g_FH2TeleCar[n][5] = MmIsAddressValid((PVOID)(car + 8)) ? *(volatile DWORD*)(car + 4) : 0; g_FH2TeleCar[n][6] = MmIsAddressValid((PVOID)(car + 8)) ? *(volatile DWORD*)(car + 8) : 0;
			g_FH2TeleCarN = n + 1;
		}
		if (k < 16 && k < g_FH2TeleCarN) { g_FH2TeleCar[k][1] = g_FH2TeleCar[k][1] + 1; if (r & 0xFF) g_FH2TeleCar[k][2] = g_FH2TeleCar[k][2] + 1; }
	}
	if (g_FH2MvWin < 24)
	{   // v1.0.109: movement statistics while the race scene runs (flow state 0x18)
		DWORD gp = *(volatile DWORD*)0x8342BA58;
		{   // v1.0.113: playback-buffer experiment level, by wall time: 8 s normal / 8 s +120 ms / 8 s +300 ms.  Only while the race scene runs.
			DWORD nowL = GetTickCount();
			if (gp >= 0x10000 && gp < 0x9FFFF000 && MmIsAddressValid((PVOID)gp) && *(volatile DWORD*)gp == 0x18)
			{
				if (!g_FH2BufT0) g_FH2BufT0 = nowL;
				g_FH2BufLevel = (g_FH2AiBufFix || g_FH2AiMsgFix) ? (((nowL - g_FH2BufT0) / 8000) % 3) : 0;
			}
			else { g_FH2BufT0 = 0; g_FH2BufLevel = 0; }
		}
		if (g_FH2MvReset) { g_FH2MvReset = 0; for (int q = 0; q < FH2_MCARS; ++q) g_FH2Mv[q].car = 0; g_FH2MvHead = g_FH2MvTail = 0; g_FH2MvWin = 0; for (int q = 0; q < FH2_SPN; ++q) g_FH2Sp[q].ctl = 0; }
		if (gp >= 0x10000 && gp < 0x9FFFF000 && MmIsAddressValid((PVOID)gp) && *(volatile DWORD*)gp == 0x18 && MmIsAddressValid((PVOID)(vt + 0x140)))
		{
			int slot = -1;
			for (int q = 0; q < FH2_MCARS; ++q) if (g_FH2Mv[q].car == car) { slot = q; break; }
			if (slot < 0)
				for (int q = 0; q < FH2_MCARS; ++q) if (g_FH2Mv[q].car == 0) { FH2MoveCar* m0 = &g_FH2Mv[q]; m0->car = car; m0->calls = m0->changes = 0; m0->ai = 0; m0->has = 0; m0->dist = 0.0f; m0->stepMax = 0.0f; m0->maxUnch = m0->maxGap = 0; m0->lastSp = m0->setW = m0->jumps = m0->jumpsSet = 0; for (int z = 0; z < 3; ++z) m0->chgL[z] = m0->jmpL[z] = 0; slot = q; break; }
			DWORD pf = *(volatile DWORD*)(vt + 0x13C);
			if (slot >= 0 && pf >= 0x82000000 && pf < 0x83700000)
			{
				FH2MoveCar* m = &g_FH2Mv[slot];
				DWORD spDelta = 0;
				{   // v1.0.112: tell the pose-write hook which car this controller belongs to, and how many writes happened since the last sample
					FH2SpEnt* se = FH2_SpFind(ctl, TRUE);
					if (se)
					{
						se->car = car;
						se->k3 = (MmIsAddressValid((PVOID)(car + 0x2DD4)) && *(volatile DWORD*)(car + 0x2DD0) == 3) ? 1 : 0;
						if (se->n >= m->lastSp) spDelta = se->n - m->lastSp;
						m->lastSp = se->n; m->setW += spDelta;
					}
				}
				BYTE raw[96];
				float* pb = (float*)(((DWORD)raw + 15) & ~15u);   // 16-byte aligned, like the game's own stack buffer
				for (int z = 0; z < 16; ++z) pb[z] = 0.0f;
				((void(*)(float*, DWORD))pf)(pb, ctl);
				DWORD now = GetTickCount();
				if (r & 0xFF) m->ai = 1;
				if (!m->has) { m->has = 1; m->t0 = m->tLast = m->tChange = now; for (int z = 0; z < 3; ++z) m->p[z] = *(DWORD*)&pb[z]; }
				else
				{
					DWORD gap = now - m->tLast; if (gap > m->maxGap) m->maxGap = gap; m->tLast = now;
					BOOL same = (*(DWORD*)&pb[0] == m->p[0]) && (*(DWORD*)&pb[1] == m->p[1]) && (*(DWORD*)&pb[2] == m->p[2]);
					if (!same)
					{
						float dx = pb[0] - *(float*)&m->p[0], dy = pb[1] - *(float*)&m->p[1], dz = pb[2] - *(float*)&m->p[2];
						float d2 = dx * dx + dy * dy + dz * dz;
						float ax = dx < 0 ? -dx : dx, ay = dy < 0 ? -dy : dy, az = dz < 0 ? -dz : dz;
						float d = ax + ay + az;   // start value for the square root (never below the true length)
						if (d > 0.0f) { for (int k = 0; k < 8; ++k) d = 0.5f * (d + d2 / d); }
						if (m->changes > 8 && d > 2.5f && d > 2.5f * (m->dist / (float)m->changes)) { m->jumps = m->jumps + 1; m->jmpL[g_FH2BufLevel % 3] = m->jmpL[g_FH2BufLevel % 3] + 1; if (spDelta) m->jumpsSet = m->jumpsSet + 1; }   // v1.0.112: a step 2.5x the car's average (and over 2.5 units) = a jump
						m->chgL[g_FH2BufLevel % 3] = m->chgL[g_FH2BufLevel % 3] + 1;
						m->changes = m->changes + 1; m->dist += d; if (d > m->stepMax) m->stepMax = d;
						DWORD un = now - m->tChange; if (un > m->maxUnch) m->maxUnch = un; m->tChange = now;
						for (int z = 0; z < 3; ++z) m->p[z] = *(DWORD*)&pb[z];
					}
				}
				m->calls = m->calls + 1;
				if (m->calls >= FH2_MWIN)
				{
					DWORD h = g_FH2MvHead;
					if (h - g_FH2MvTail < FH2_MQ)
					{
						FH2MoveRec* rc = &g_FH2MvQ[h % FH2_MQ];
						DWORD span = m->tLast - m->t0; DWORD un = m->tLast - m->tChange; if (un > m->maxUnch) m->maxUnch = un;
						rc->car = m->car; rc->win = g_FH2MvWin; rc->calls = m->calls; rc->changes = m->changes; rc->span = span; rc->maxUnch = m->maxUnch; rc->maxGap = m->maxGap;
						rc->dist = (int)(m->dist * 100.0f); rc->speed = span ? (int)(m->dist * 100000.0f / (float)span) : 0; rc->stepMax = (int)(m->stepMax * 100.0f); rc->ai = m->ai;
						rc->kind = rc->k98 = rc->drv = rc->drvvt = rc->fn9c = 0xFFFFFFFF;
						for (int z = 0; z < 3; ++z) { rc->chgL[z] = m->chgL[z]; rc->jmpL[z] = m->jmpL[z]; }
						rc->setW = m->setW; rc->jumps = m->jumps; rc->jumpsSet = m->jumpsSet; rc->skip = 0; rc->expOn = (g_FH2AiSnapFix && ((g_FH2MvWin >> 1) & 1)) ? 1 : 0;
						for (int z = 0; z < 3; ++z) { rc->lr[z] = 0; rc->lrn[z] = 0; }
						{
							FH2SpEnt* se2 = FH2_SpFind(ctl, FALSE);
							if (se2) { rc->skip = se2->skip; se2->skip = 0; for (int z = 0; z < 3; ++z) { rc->lr[z] = se2->lr[z]; rc->lrn[z] = se2->lrn[z]; se2->lr[z] = 0; se2->lrn[z] = 0; } }
						}
						if (MmIsAddressValid((PVOID)(car + 0x32A0)))
						{
							rc->kind = *(volatile DWORD*)(car + 0x2DD0); rc->k98 = *(volatile DWORD*)(car + 0x3298); rc->drv = *(volatile DWORD*)(car + 0x30C0);
							if (rc->drv >= 0x10000 && rc->drv < 0x9FFFF000 && MmIsAddressValid((PVOID)rc->drv))
							{
								rc->drvvt = *(volatile DWORD*)rc->drv;
								if (rc->drvvt >= 0x10000 && rc->drvvt < 0x9FFFF000 && MmIsAddressValid((PVOID)(rc->drvvt + 0xA0))) rc->fn9c = *(volatile DWORD*)(rc->drvvt + 0x9C);
							}
						}
						g_FH2MvHead = h + 1;
					}
					m->calls = 0; m->changes = 0; m->has = 0; m->dist = 0.0f; m->stepMax = 0.0f; m->maxUnch = m->maxGap = 0; m->setW = m->jumps = m->jumpsSet = 0; for (int z = 0; z < 3; ++z) m->chgL[z] = m->jmpL[z] = 0;
					if (slot == 0) g_FH2MvWin = g_FH2MvWin + 1;   // window counter follows the first car
				}
			}
		}
	}
	if ((r & 0xFF) && g_FH2AiKeep && !g_FH2NoBotCollision && MmIsAddressValid((PVOID)(con + 0x2C)) && *(volatile DWORD*)(con + 0x28) == 7)
	{
		g_FH2TeleCut = g_FH2TeleCut + 1;
		DWORD n = g_FH2TeleRecN;
		if (n < 16)
		{
			BOOL seen = FALSE;
			for (DWORD i = 0; i < n; ++i) if (g_FH2TeleRec[i][0] == car) seen = TRUE;
			if (!seen) { g_FH2TeleRec[n][0] = car; g_FH2TeleRec[n][1] = vt; g_FH2TeleRec[n][2] = fn; g_FH2TeleRec[n][3] = *(volatile DWORD*)(car + 8); g_FH2TeleRecN = n + 1; }
		}
		return 0;
	}
	if (r & 0xFF) g_FH2TeleHuman = g_FH2TeleHuman + 1;
	return r;
}
// v1.0.110 EXPERIMENT (ini AiKindFix = true).  The v1.0.109 movement log showed that on BOTH consoles exactly 3 of the 6 AI cars have a jumpy position and 3 are smooth,
// and the jumpy ones are the cars with car+0x2DD0 == 3 (the smooth AI cars have 1; humans 0 / 2).  The car set-up code (825431C0 in 82542E10 and 82543C24 in 82543778) sets that
// value to 1 when the driver object's virtual +0x9C says yes and to 3 when it says no:  subfic/subfe/rlwinm/addi r11,r11,3.  Replacing the 'addi r11,r11,3' by 'li r11,1'
// gives every such car kind 1.  Only cars that already have kind 1 or 3 (the AI cars) reach this code.
// v1.0.111 (read-only): 825E39F8 is the game's "give this player a car" callback.  It is where the AI car gets driver kind 1 (6th argument r6 == 0) or 3 (r6 != 0);
// the kind-3 AI cars are the 3 whose position jumps (and the kind patch above did not fix them).  This hook only RECORDS the arguments (r3..r10 and the return
// address) of each call so the log shows what r6 is and which AI players get it.  Replaced: mflr r12 / bl 832FFF74 / stwu r1,-0x80(r1) / mr r27,r6.
static DWORD g_FH2PcbRec[24][10];
static volatile DWORD g_FH2PcbN = 0;
static BOOL g_FH2PcbInstalled = FALSE;
VOID FH2_PlayerCbNote(DWORD lr, DWORD* regs)
{
	DWORD n = g_FH2PcbN;
	if (n < 24)
	{
		g_FH2PcbRec[n][0] = lr;
		for (int i = 0; i < 8; ++i) g_FH2PcbRec[n][1 + i] = regs[i];   // r3..r10
		DWORD r6 = regs[3];
		g_FH2PcbRec[n][9] = (r6 >= 0x10000 && r6 < 0x9FFFF000 && MmIsAddressValid((PVOID)r6)) ? *(volatile DWORD*)r6 : 0xFFFFFFFF;
	}
	g_FH2PcbN = n + 1;
}
__declspec(naked) VOID FH2_PlayerCbHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0xA0(r1)
		stw     r3, 0x70(r1)
		stw     r4, 0x74(r1)
		stw     r5, 0x78(r1)
		stw     r6, 0x7C(r1)
		stw     r7, 0x80(r1)
		stw     r8, 0x84(r1)
		stw     r9, 0x88(r1)
		stw     r10, 0x8C(r1)
		stw     r12, 0x90(r1)
		mr      r3, r12
		addi    r4, r1, 0x70
		bl      FH2_PlayerCbNote
		lwz     r3, 0x70(r1)
		lwz     r4, 0x74(r1)
		lwz     r5, 0x78(r1)
		lwz     r6, 0x7C(r1)
		lwz     r7, 0x80(r1)
		lwz     r8, 0x84(r1)
		lwz     r9, 0x88(r1)
		lwz     r10, 0x8C(r1)
		lwz     r12, 0x90(r1)
		addi    r1, r1, 0xA0
		// the four replaced instructions:  mflr r12 (done above) / bl 832FFF74 / stwu r1,-0x80(r1) / mr r27,r6
		lis     r11, 0x832F
		ori     r11, r11, 0xFF74
		mtctr   r11
		bctrl
		stwu    r1, -0x80(r1)
		mr      r27, r6
		lis     r11, 0x825E
		ori     r11, r11, 0x3A08
		mtctr   r11
		bctr
	}
}
static VOID FH2_InstallPlayerCb()
{
	if (!g_FH2AiKeep || g_FH2PcbInstalled) return;
	DWORD* f = (DWORD*)0x825E39F8;
	if (!MmIsAddressValid((PVOID)f) || !MmIsAddressValid((PVOID)(f + 9))) { FH2_Log("v1.0.111 AI: player-car callback hook SKIPPED (address not valid)."); return; }
	if (f[0] == 0x7D8802A6 && FH2_PW(f + 1, 0x48D1C579) && f[2] == 0x9421FF80 && f[3] == 0x7CDB3378 && f[4] == 0x7D5D5378)
	{
		PatchInJump(f, (DWORD)&FH2_PlayerCbHook, FALSE);
		FH2_FlushCode(f, 16);
		g_FH2PcbInstalled = TRUE;
		FH2_Log("v1.0.111 AI: player-car callback (825E39F8) hooked: its arguments are logged (PLAYERCB), no change of behaviour.");
	}
	else
		FH2_Log("v1.0.111 AI: player-car callback hook SKIPPED (found %08X %08X %08X %08X %08X).", f[0], f[1], f[2], f[3], f[4]);
}

static VOID FH2_InstallAiKind()
{
	static BOOL done = FALSE;
	if (done || !g_FH2AiKindFix) return;
	static const DWORD sites[2] = { 0x825431C0, 0x82543C24 };
	BOOL okAll = TRUE;
	for (int i = 0; i < 2; ++i)
	{
		DWORD* f = (DWORD*)sites[i];
		if (!MmIsAddressValid((PVOID)(f - 3)) || !MmIsAddressValid((PVOID)(f + 2))) { okAll = FALSE; continue; }
		if (f[-3] == 0x216B0000 && f[-2] == 0x7D6B5910 && f[-1] == 0x556B003C && f[0] == 0x396B0003 && f[1] == 0x917F3298)
		{
			f[0] = 0x39600001;   // li r11, 1
			FH2_FlushCode(f, 4);
			FH2_Log("v1.0.110 AI: driver kind (car+0x2DD0 / +0x3298) fixed to 1 at 0x%08X (AiKindFix).", sites[i]);
		}
		else if (f[0] == 0x39600001) FH2_Log("v1.0.110 AI: driver kind already patched at 0x%08X.", sites[i]);
		else { okAll = FALSE; FH2_Log("v1.0.110 AI: driver kind patch SKIPPED at 0x%08X (found %08X %08X %08X %08X %08X).", sites[i], f[-3], f[-2], f[-1], f[0], f[1]); }
	}
	done = okAll;
}

static VOID FH2_InstallTelePred()
{
	if (!g_FH2AiKeep || g_FH2TeleInstalled) return;
	DWORD* f = (DWORD*)0x82509288;
	if (!MmIsAddressValid((PVOID)f) || !MmIsAddressValid((PVOID)(f + 9))) { FH2_Log("v1.0.78 AI: teleport-state test hook SKIPPED (address not valid)."); return; }
	if (f[0] == 0x7D8802A6 && f[2] == 0xFBE1FFF0 && f[3] == 0x9421FFA0 && f[4] == 0x3D608345 && f[5] == 0x7C7F1B78 && f[6] == 0x806BDA70 && f[7] == 0x2B030000)
	{
		PatchInJump(f, (DWORD)&FH2_TeleportPred, FALSE);
		FH2_FlushCode(f, 16);
		g_FH2TeleInstalled = TRUE;
		FH2_Log("v1.0.78 AI: 'car needs teleport state' test (82509288) replaced: no car is put into the non-colliding teleport state while a Pro lobby exists (AiKeep) = bot collision.");
	}
	else
		FH2_Log("v1.0.78 AI: teleport-state test hook SKIPPED (found %08X %08X %08X %08X %08X %08X %08X %08X).", f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]);
}

// v1.0.78: PURE SKILL BOT CARS.  In Pure Skill every human gets the one rental car of the race class (VW Rabbit GTI D, Ford Escort RS Cosworth C, BMW M3 B,
// Audi RS 5 A, Corvette ZR1 S1, Pagani Zonda Cinque S2 = the 6 cars with IsRentable=1 in the game database), but the bots got random cars of the class.
// The game picks a car with CLobbyPlayer::SelectRandomCarForPlayer (82A03ED0); its 4th argument means "rental cars only" and is put into the car
// search as "Garage.IsRentable=1".  The lobby has a "rental only" byte at +0x463 (the game passes it for humans).  This hook changes the 4th argument to 1
// for an AI driver when that byte is set, and notes every call (player type, class, argument, byte) so the log shows what the game really does.
static volatile DWORD g_FH2CarN = 0;
static DWORD g_FH2CarRec[24][4];
static BOOL g_FH2CarInstalled = FALSE;
DWORD FH2_CarNote(DWORD lr, DWORD pl, DWORD cls, DWORD flag)
{
	DWORD con = *(volatile DWORD*)0x8344DA70, t28 = 0xFFFF, f463 = 0xFF, ptype = 0xFF;
	if (con >= 0x10000 && con < 0x9FFFF000 && MmIsAddressValid((PVOID)(con + 0x470))) { t28 = *(volatile DWORD*)(con + 0x28); f463 = *(volatile BYTE*)(con + 0x463); }
	if (pl >= 0x10000 && pl < 0x9FFFF000 && MmIsAddressValid((PVOID)(pl + 8))) ptype = *(volatile BYTE*)(pl + 7);
	DWORD nf = flag & 0xFF;
	if (g_FH2AiKeep && ptype == 1 && t28 == 7 && f463 != 0 && f463 != 0xFF && nf == 0) nf = 1;
	DWORD n = g_FH2CarN;
	if (n < 24)
	{
		g_FH2CarRec[n][0] = lr; g_FH2CarRec[n][1] = (ptype & 0xFF) | ((cls & 0xFF) << 8) | ((flag & 0xFF) << 16) | ((nf & 0xFF) << 24);
		g_FH2CarRec[n][2] = f463 | (t28 << 8); g_FH2CarRec[n][3] = 0;
	}
	g_FH2CarN = n + 1;
	return nf;
}
__declspec(naked) VOID FH2_CarHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x90(r1)
		stw     r3, 0x70(r1)
		stw     r4, 0x74(r1)
		stw     r5, 0x78(r1)
		stw     r6, 0x7C(r1)
		stw     r7, 0x80(r1)
		stw     r8, 0x84(r1)
		stw     r12, 0x88(r1)
		mr      r3, r12
		lwz     r4, 0x70(r1)
		lwz     r5, 0x78(r1)
		lwz     r6, 0x7C(r1)
		bl      FH2_CarNote
		mr      r10, r3
		lwz     r3, 0x70(r1)
		lwz     r4, 0x74(r1)
		lwz     r5, 0x78(r1)
		mr      r6, r10
		lwz     r7, 0x80(r1)
		lwz     r8, 0x84(r1)
		lwz     r12, 0x88(r1)
		addi    r1, r1, 0x90
		// replaced at 0x82A03ED0: mflr r12 / bl 0x832FFF54 / stwu r1,-0x270(r1) / lwz r11,0(r4)
		lis     r10, 0x832F
		ori     r10, r10, 0xFF54
		mtctr   r10
		bctrl
		stwu    r1, -0x270(r1)
		lwz     r11, 0(r4)
		lis     r10, 0x82A0
		ori     r10, r10, 0x3EE0
		mtctr   r10
		bctr
	}
}
static VOID FH2_InstallCarHook()
{
	if (!g_FH2AiKeep || g_FH2CarInstalled) return;
	DWORD* f = (DWORD*)0x82A03ED0;
	if (!MmIsAddressValid((PVOID)f) || !MmIsAddressValid((PVOID)(f + 9))) { FH2_Log("v1.0.78 AI: car selection hook SKIPPED (address not valid)."); return; }
	if (f[0] == 0x7D8802A6 && FH2_PW(f + 1, 0x488FC081) && f[2] == 0x9421FD90 && f[3] == 0x81640000 && f[4] == 0x7C741B78)
	{
		PatchInJump(f, (DWORD)&FH2_CarHook, FALSE);
		FH2_FlushCode(f, 16);
		g_FH2CarInstalled = TRUE;
		FH2_Log("v1.0.78 AI: car selection (82A03ED0) hooked: a bot in a 'rental cars only' lobby (Pure Skill) gets the rental car of its class; every call is logged.");
	}
	else
		FH2_Log("v1.0.78 AI: car selection hook SKIPPED (found %08X %08X %08X %08X %08X).", f[0], f[1], f[2], f[3], f[4]);
}

// v1.0.78: DRIVATARS ON / OFF AND COUNT FROM THE INI (Drivatars, DrivatarCount).  CLobby::UpdateAIPlayers (82 9EA3A8) reads the lobby's "max AI players" byte
// (+0x1D1) first thing and then adds or removes AI drivers to match it.  This hook runs just before that and writes the byte for a lobby this console hosts
// (type 7): Drivatars = false -> 0; Drivatars = true -> DrivatarCount (1..7, at most max players - 1), but ONLY when the server allowed AI for this lobby at all
// (the value the game got from the server's game options is remembered as the allowance: 0 = Playground / no ai_players.txt = never any drivatars).
// It is installed whatever the ini says, so a server that allows AI cannot put drivatars into a lobby of a player who switched them off.
static DWORD g_FH2AiAllow = 0, g_FH2AiLastWritten = 0xFFFFFFFF;
static volatile DWORD g_FH2AiSetN = 0;
static DWORD g_FH2AiSetRec[12][4];
static BOOL g_FH2AiCountInstalled = FALSE;
VOID FH2_AiCountSet(DWORD con)
{
	if (con < 0x10000 || con >= 0x9FFFF000 || !MmIsAddressValid((PVOID)(con + 0x200)) || !MmIsAddressValid((PVOID)(con + 0x1D8))) return;
	if (*(volatile DWORD*)(con + 0x28) != 7 || *(volatile BYTE*)(con + 0x158) == 0) return;   // only a Pro-type lobby that this console hosts
	DWORD cur = *(volatile BYTE*)(con + 0x1D1), maxp = *(volatile BYTE*)(con + 0x1D0);
	if (cur != g_FH2AiLastWritten) g_FH2AiAllow = cur;   // somebody else (the game, from the server's options) set the byte: that is what the server allows
	DWORD want = 0;
	if (g_FH2Drivatars && g_FH2AiAllow > 0)
	{
		want = g_FH2DrivCount;
		if (want > 7) want = 7;
		if (maxp > 1 && want > maxp - 1) want = maxp - 1;
		if (want < 1) want = 1;
	}
	if (cur != want)
	{
		*(volatile BYTE*)(con + 0x1D1) = (BYTE)want;
		DWORD n = g_FH2AiSetN;
		if (n < 12) { g_FH2AiSetRec[n][0] = con; g_FH2AiSetRec[n][1] = cur; g_FH2AiSetRec[n][2] = want; g_FH2AiSetRec[n][3] = g_FH2AiAllow | (g_FH2Drivatars ? 0x100 : 0); }
		g_FH2AiSetN = n + 1;
	}
	g_FH2AiLastWritten = want;
}
__declspec(naked) VOID FH2_AiCountHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x90(r1)
		stw     r3, 0x70(r1)
		stw     r4, 0x74(r1)
		stw     r12, 0x7C(r1)
		bl      FH2_AiCountSet
		lwz     r3, 0x70(r1)
		lwz     r4, 0x74(r1)
		lwz     r12, 0x7C(r1)
		addi    r1, r1, 0x90
		// replaced at 0x829EA3A8: mflr r12 / bl 0x832FFF74 / stwu r1,-0xA0(r1) / lbz r30,0x1D1(r3)
		lis     r10, 0x832F
		ori     r10, r10, 0xFF74
		mtctr   r10
		bctrl
		stwu    r1, -0xA0(r1)
		lbz     r30, 0x1D1(r3)
		lis     r10, 0x829E
		ori     r10, r10, 0xA3B8
		mtctr   r10
		bctr
	}
}
static VOID FH2_InstallAiCountHook()
{
	if (g_FH2AiCountInstalled) return;
	DWORD* f = (DWORD*)0x829EA3A8;
	if (!MmIsAddressValid((PVOID)f) || !MmIsAddressValid((PVOID)(f + 9))) { FH2_Log("v1.0.78 DRIVATARS: hook SKIPPED (address not valid)."); return; }
	if (f[0] == 0x7D8802A6 && FH2_PW(f + 1, 0x48915BC9) && f[2] == 0x9421FF60 && f[3] == 0x8BC301D1 && f[4] == 0x3D60829D)
	{
		PatchInJump(f, (DWORD)&FH2_AiCountHook, FALSE);
		FH2_FlushCode(f, 16);
		g_FH2AiCountInstalled = TRUE;
		FH2_Log("v1.0.78 DRIVATARS: UpdateAIPlayers (829EA3A8) hooked: Drivatars=%d DrivatarCount=%u (1..7).", g_FH2Drivatars ? 1 : 0, g_FH2DrivCount);
	}
	else
		FH2_Log("v1.0.78 DRIVATARS: hook SKIPPED (found %08X %08X %08X %08X %08X).", f[0], f[1], f[2], f[3], f[4]);
}

static VOID FH2_InstallMeetHook()
{
	FH2_InstallAiCountHook(); // v1.0.78
	FH2_InstallCarHook(); // v1.0.78
	FH2_InstallTelePred(); // v1.0.78
	FH2_InstallAiKind(); // v1.0.110
	FH2_InstallPlayerCb(); // v1.0.111
	FH2_InstallSetPose(); // v1.0.112
	FH2_InstallAllow(); // v1.0.113
	FH2_InstallMsg(); // v1.0.114
	FH2_InstallCollHooks(); // v1.0.72
	FH2_InstallReadyPred(); // v1.0.71
	// v1.0.70: the state trail (v1.0.69) recorded nothing, not installed any more
	FH2_InstallInGamePred(); // v1.0.68
	FH2_InstallAiBlock();   // v1.0.63
	FH2_InstallKickHooks(); // v1.0.65
	if (g_FH2MeetHookInstalled) return;
	if (!g_FH2SoloStart && !g_FH2LobbyView) { FH2_Log("v1.0.58 start-gate: SoloStart and LobbyView are both off in FH2Revival.ini, nothing installed."); return; }
	DWORD hits = 0, at = 0;
	for (DWORD page = 0x82000000; page < 0x83704000 && hits < 2; page += 0x1000)
	{
		if (!MmIsAddressValid((PVOID)page) || !MmIsAddressValid((PVOID)(page + 0xFFC))) continue;
		for (DWORD a = page; a < page + 0x1000 - 26 * 4; a += 4)
		{
			// match the function BODY (words 4..29); the 4-word prologue differs between builds (bl save-helper vs inline stw r12,-8(r1))
			const DWORD* q = (const DWORD*)a;
			if (FH2_SigNorm(q[0]) != FH2_SigNorm(g_FH2MeetSig[4])) continue;
			BOOL m = TRUE;
			for (int k = 1; k < 26; ++k) if (FH2_SigNorm(q[k]) != FH2_SigNorm(g_FH2MeetSig[4 + k])) { m = FALSE; break; }
			if (!m) continue;
			const DWORD* f = (const DWORD*)(a - 16);
			if (MmIsAddressValid((PVOID)(a - 16)) && f[0] == 0x7D8802A6 && f[2] == 0xFBE1FFF0 && f[3] == 0x9421FFA0) { ++hits; at = a - 16; }
		}
	}
	DWORD* p = (DWORD*)0x829E48A0;
	DWORD* p2 = (DWORD*)0x829E31F8;
	FH2_Log("v1.0.58 start-gate search: %u match(es), first at %08X.  Words at 829E48A0: %08X %08X %08X %08X  at 829E31F8: %08X %08X %08X %08X",
		hits, at, p[0], p[1], p[2], p[3], p2[0], p2[1], p2[2], p2[3]);
	if (hits != 1) { FH2_Log("v1.0.58 start-gate hook SKIPPED (need exactly one match)."); return; }
	const DWORD* c = (const DWORD*)at;
	// decode the addresses and offsets from the function's own instructions (same shape as the analysed build)
	if ((c[4] >> 26) != 15 || (c[6] >> 26) != 14 || (c[7] >> 26) != 18 || (c[8] >> 26) != 32 || (c[11] >> 26) != 15 || (c[13] >> 26) != 14 ||
		(c[14] >> 26) != 18 || (c[17] >> 26) != 32 || (c[20] >> 26) != 32 || (c[21] >> 26) != 11 || (c[23] >> 26) != 34 || (c[26] >> 26) != 32 || (c[28] >> 26) != 11)
	{ FH2_Log("v1.0.58 start-gate hook SKIPPED (instruction shape differs)."); return; }
	g_FH2MeetPredA = ((DWORD)(LONG)(SHORT)(c[4] & 0xFFFF) << 16) + (DWORD)(LONG)(SHORT)(c[6] & 0xFFFF);
	g_FH2MeetPredB = ((DWORD)(LONG)(SHORT)(c[11] & 0xFFFF) << 16) + (DWORD)(LONG)(SHORT)(c[13] & 0xFFFF);
	g_FH2MeetCountFn = FH2_BlTarget(at + 7 * 4, c[7]);
	g_FH2MeetOffMin = c[8] & 0xFFFF; g_FH2MeetOff96C = c[17] & 0xFFFF; g_FH2MeetOffType = c[20] & 0xFFFF; g_FH2MeetTypeB = c[21] & 0xFFFF;
	g_FH2MeetOffFlag = c[23] & 0xFFFF; g_FH2MeetOffL = c[26] & 0xFFFF; g_FH2MeetLCmp = c[28] & 0xFFFF;
	FH2_Log("v1.0.58 start-gate decoded: count fn %08X predA %08X predB %08X offsets min=%X f96c=%X type=%X flag=%X L=%X typeB=%u lcmp=%u",
		g_FH2MeetCountFn, g_FH2MeetPredA, g_FH2MeetPredB, g_FH2MeetOffMin, g_FH2MeetOff96C, g_FH2MeetOffType, g_FH2MeetOffFlag, g_FH2MeetOffL, g_FH2MeetTypeB, g_FH2MeetLCmp);
	if (!MmIsAddressValid((PVOID)g_FH2MeetCountFn) || !MmIsAddressValid((PVOID)g_FH2MeetPredA) || !MmIsAddressValid((PVOID)g_FH2MeetPredB))
	{ FH2_Log("v1.0.58 start-gate hook SKIPPED (decoded addresses invalid)."); return; }
	PatchInJump((DWORD*)at, (DWORD)&FH2_MeetHook, FALSE);
	FH2_FlushCode((VOID*)at, 16);
	g_FH2MeetHookInstalled = TRUE;
	FH2_Log("v1.0.58 start-gate hook installed at %08X (SoloStart=%d).", at, g_FH2SoloStart ? 1 : 0);
}
static VOID FH2_MeetSample(DWORD now)
{
	static DWORD lastSig = 0, lastLog = 0; static LONG logged = 0;
	if (!g_FH2MeetHookInstalled) return;
	DWORD n = g_FH2MeetN;
	if (n == g_FH2MeetLogged) return;
	g_FH2MeetLogged = n;
	DWORD v[15];
	for (int i = 0; i < 15; ++i) v[i] = g_FH2MeetV[i];
	DWORD sig = 0;
	for (int i = 0; i < 15; ++i) sig = sig * 31 + v[i];
	if (sig == lastSig && (DWORD)(now - lastLog) < 30000) return;
	lastSig = sig; lastLog = now;
	if (logged >= 400) return;
	++logged;
	FH2_Log("v1.0.55 MEET: calls=%u  humans(n1)=%u inRace(n2)=%u minPlayers=%u  f96c=%u flag=%u L+4=%u  type=%u state(+2C)=%u +30=%u host=%u count(+10C)=%u  FORCED=%u result=%u  settings(+1D0)=%08X AIcount=%u",
		n, v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12], v[13], v[14]);
}

// v1.0.98: JOINWAIT EXPERIMENT (ini JoinWait = true).  v1.0.97 logs: a joiner's lobby reaches state 6 (launching) while the game's top-level state word
// (0x8342BA58 -> word 0) is still 0x18 (= lobby / idle); the state-6 handler (0x829F1E28) then sends it straight back to state 4 (lobby) 100 ms later.  On
// the host that word leaves 0x18 in the same 20 ms as state 6 starts (-> 9 -> 0xC -> 0x15 = loading).  This hook replaces the handler's test
// "if (state word == 0x18) set lobby state 4" (4 instructions at 0x829F1E40): for a NON-host lobby of type 7 the abort is held back for up to 20 s,
// so the log (WATCH lines) shows whether the state word ever leaves 0x18 on a joiner.  Everything else is unchanged.
extern BOOL g_FH2JoinWait;   // defined in CoreHooks.cpp
extern BOOL g_FH2ForceEnter; // defined in CoreHooks.cpp (v1.0.100)
static BOOL g_FH2JoinWaitInstalled = FALSE;
DWORD FH2_JoinWaitDecide(DWORD lobby)
{
	const DWORD ABORT = 0x829F1E50, KEEP = 0x829F1E5C;
	static DWORD firstTick = 0, lastCall = 0, lastLobby = 0, forcedLobby = 0, forcedTick = 0; static LONG logged = 0; static BOOL graceLogged = FALSE, afterLogged = FALSE;
	DWORD gp = *(volatile DWORD*)0x8342BA58, g = 0xFFFFFFFF;
	if (gp >= 0x10000 && gp < 0x9FFFFF00 && MmIsAddressValid((PVOID)gp)) g = *(volatile DWORD*)gp;
	if (g != 0x18) { firstTick = 0; graceLogged = FALSE; return KEEP; }
	if (!(g_FH2JoinWait || g_FH2ForceEnter) || lobby < 0x10000 || lobby >= 0x9FFFFF00 || !MmIsAddressValid((PVOID)(lobby + 0x160))) return ABORT;
	DWORD host = *(volatile BYTE*)(lobby + 0x158), type = *(volatile DWORD*)(lobby + 0x28);
	if (host || type != 7) return ABORT;
	DWORD now = GetTickCount();
	if (g_FH2ForceEnter)
	{
		// v1.0.100 EXPERIMENT: this is what the host's launch does (via 0x829E77E0 -> 0x829D6CB8) and what a joiner never gets to do: ask the game's flow manager
		// (0x8342BA58 object, request function 0x825D4EF8) to leave the lobby and load.
		// v1.0.101: ONCE per launch.  v1.0.100 log: the first call gave the joiner the real loading screen (flow 8 -> 9 -> C -> E -> 0x15), and when that load was
		// finished the word fell back to 0x18 (the host does the same ~10 s after its start); the second call then started a second, endless loading screen.
		// So once the flow was started for this lobby (within 120 s), a return of the word to 0x18 is handled by the game's own code again (= the host's behaviour).
		if (lobby != forcedLobby || (DWORD)(now - forcedTick) > 120000)
		{
			forcedLobby = lobby; forcedTick = now; afterLogged = FALSE;
			FH2_Log("v1.0.100 FORCEENTER: joiner in lobby state 6, game state still 0x18 - calling the game's own enter-game-flow 0x829D6CB8(lobby=%08X)", lobby);
			((VOID(*)(DWORD))0x829D6CB8)(lobby);
			DWORD g2 = 0xFFFFFFFF; if (gp >= 0x10000 && gp < 0x9FFFFF00 && MmIsAddressValid((PVOID)gp)) g2 = *(volatile DWORD*)gp;
			FH2_Log("v1.0.100 FORCEENTER: returned, game state is now %08X", g2);
			return KEEP;
		}
		if (!g_FH2JoinWait)
		{
			if (!afterLogged) { afterLogged = TRUE; FH2_Log("v1.0.101 FORCEENTER: the flow was started %u ms ago and the game state is back to 0x18 - not forcing again, the game's own lobby code goes on (same as on the host)", (DWORD)(now - forcedTick)); }
			return ABORT;
		}
	}
	if (!firstTick || lobby != lastLobby || (DWORD)(now - lastCall) > 2000) { firstTick = now; graceLogged = FALSE; }
	lastCall = now; lastLobby = lobby;
	if ((DWORD)(now - firstTick) < 20000)
	{
		if (!graceLogged && logged < 20) { graceLogged = TRUE; ++logged; FH2_Log("v1.0.98 JOINWAIT: joiner in lobby state 6 with the game state still 0x18 - NOT going back to the lobby (grace 20 s, lobby=%08X)", lobby); }
		return KEEP;
	}
	if (logged < 20) { ++logged; FH2_Log("v1.0.98 JOINWAIT: 20 s are over, the game state is still 0x18 - going back to the lobby"); }
	return ABORT;
}
__declspec(naked) VOID FH2_JoinWaitHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x60(r1)
		stw     r12, 0x48(r1)
		mr      r3, r31
		bl      FH2_JoinWaitDecide
		lwz     r12, 0x48(r1)
		addi    r1, r1, 0x60
		mtlr    r12
		mtctr   r3
		bctr
	}
}
// v1.0.99: DIAGNOSTIC, three small hooks that only LOG (id 1 = 0x829E77E0 "start launch": the only code that puts a lobby into state 6; id 2 = 0x829F0EE8: the
// code that receives the host's launch info on a joiner and sets +0xAD; id 3 = 0x829EA248: the lobby's start-or-wait step).  Each call is noted with its caller chain,
// the game state word, the lobby state and the object the launch code tests ("*(0x83422224)+4": non-zero = state 6, zero = back to state 4).
// v1.0.98 log: the joiner reaches state 6 but the game state word never leaves 0x18; this shows WHO starts the launch on the joiner and on the host.
static volatile DWORD g_FH2FnN = 0;
static DWORD g_FH2FnRing[32][20];
static BOOL g_FH2FnHooksInstalled = FALSE;
VOID FH2_FnNote(DWORD id, DWORD obj, DWORD a1, DWORD caller, DWORD sp)
{
	DWORD n = g_FH2FnN;
	DWORD* e = g_FH2FnRing[n & 31];
	for (int q = 0; q < 20; ++q) e[q] = 0xFFFFFFFF;
	e[0] = GetTickCount(); e[1] = id; e[2] = obj; e[3] = a1; e[4] = caller;
	DWORD s = sp, k = 0;
	for (; k < 3; ++k)
	{
		if (s < 0x70000000 || s >= 0x80000000 || (s & 7) || !MmIsAddressValid((PVOID)s)) break;
		DWORD prev = *(volatile DWORD*)s;
		if (prev <= s || prev >= 0x80000000 || (prev & 7) || !MmIsAddressValid((PVOID)(prev - 8))) break;
		DWORD ra = *(volatile DWORD*)(prev - 8);
		if (ra < 0x82000000 || ra >= 0x84000000) break;
		e[5 + k] = ra;
		s = prev;
	}
	DWORD gp = *(volatile DWORD*)0x8342BA58;
	if (gp >= 0x10000 && gp < 0x9FFFFF00 && MmIsAddressValid((PVOID)gp)) e[8] = *(volatile DWORD*)gp;
	if (obj >= 0x10000 && obj < 0x9FFFFF00 && MmIsAddressValid((PVOID)obj) && MmIsAddressValid((PVOID)(obj + 0x160)))
	{ e[9] = *(volatile DWORD*)(obj + 0x2C); e[10] = *(volatile BYTE*)(obj + 0x158); }
	DWORD lo = *(volatile DWORD*)0x83422224;
	if (lo >= 0x10000 && lo < 0x9FFFFF00 && MmIsAddressValid((PVOID)(lo + 4))) e[11] = *(volatile DWORD*)(lo + 4);
	if (id == 5)   // 0x825D4EF8 (flow manager request): obj = the manager, a1 = the request; show the manager's state/mode and the request's mode
	{
		e[9] = e[10] = e[11] = 0xFFFFFFFF;
		if (obj >= 0x10000 && obj < 0x9FFFFF00 && MmIsAddressValid((PVOID)(obj + 8))) { e[10] = *(volatile DWORD*)obj; e[11] = *(volatile DWORD*)(obj + 4); }
		if (a1 >= 0x10000 && a1 < 0x9FFFFF00 && MmIsAddressValid((PVOID)(a1 + 8))) e[9] = *(volatile DWORD*)(a1 + 4);
	}
	if ((id == 2 || id == 5 || id == 6) && a1 >= 0x10000 && a1 < 0x9FFFFF00 && MmIsAddressValid((PVOID)a1) && MmIsAddressValid((PVOID)(a1 + 0x1C)))
		for (int q = 0; q < 8; ++q) e[12 + q] = *(volatile DWORD*)(a1 + 4 * q);   // first words of the message / request object
	g_FH2FnN = n + 1;
}
__declspec(naked) VOID FH2_FnHookLaunch()   // 0x829E77E0: mflr r12 / bl 0x832FFF74 / stwu r1,-0xA0(r1) / lwz r10,0x28(r3)
{
	__asm
	{
		mflr    r12
		mr      r7, r1
		stwu    r1, -0x60(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r12, 0x48(r1)
		mr      r6, r12
		mr      r5, r4
		mr      r4, r3
		li      r3, 1
		bl      FH2_FnNote
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r12, 0x48(r1)
		addi    r1, r1, 0x60
		lis     r10, 0x832F
		ori     r10, r10, 0xFF74
		mtctr   r10
		bctrl
		stwu    r1, -0xA0(r1)
		lwz     r10, 0x28(r3)
		lis     r11, 0x829E
		ori     r11, r11, 0x77F0
		mtctr   r11
		bctr
	}
}
__declspec(naked) VOID FH2_FnHookDesc()   // 0x829F0EE8: mflr r12 / bl 0x832FFF88 / std r30,-0x18(r1) / std r31,-0x10(r1)
{
	__asm
	{
		mflr    r12
		mr      r7, r1
		stwu    r1, -0x60(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r12, 0x48(r1)
		mr      r6, r12
		mr      r5, r4
		mr      r4, r3
		li      r3, 2
		bl      FH2_FnNote
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r12, 0x48(r1)
		addi    r1, r1, 0x60
		lis     r10, 0x832F
		ori     r10, r10, 0xFF88
		mtctr   r10
		bctrl
		std     r30, -0x18(r1)
		std     r31, -0x10(r1)
		lis     r11, 0x829F
		ori     r11, r11, 0x0EF8
		mtctr   r11
		bctr
	}
}
__declspec(naked) VOID FH2_FnHookStart()   // 0x829EA248: mflr r12 / bl 0x832FFF88 / std r31,-0x10(r1) / stwu r1,-0x60(r1)
{
	__asm
	{
		mflr    r12
		mr      r7, r1
		stwu    r1, -0x60(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r12, 0x48(r1)
		mr      r6, r12
		mr      r5, r4
		mr      r4, r3
		li      r3, 3
		bl      FH2_FnNote
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r12, 0x48(r1)
		addi    r1, r1, 0x60
		lis     r10, 0x832F
		ori     r10, r10, 0xFF88
		mtctr   r10
		bctrl
		std     r31, -0x10(r1)
		stwu    r1, -0x60(r1)
		lis     r11, 0x829E
		ori     r11, r11, 0xA258
		mtctr   r11
		bctr
	}
}
__declspec(naked) VOID FH2_FnHookEnter()   // 0x829D6CB8 "enter game flow": mflr r12 / bl 0x832FFF88 / std r30,-0x18(r1) / std r31,-0x10(r1)
{
	__asm
	{
		mflr    r12
		mr      r7, r1
		stwu    r1, -0x60(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r12, 0x48(r1)
		mr      r6, r12
		mr      r5, r4
		mr      r4, r3
		li      r3, 4
		bl      FH2_FnNote
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r12, 0x48(r1)
		addi    r1, r1, 0x60
		lis     r10, 0x832F
		ori     r10, r10, 0xFF88
		mtctr   r10
		bctrl
		std     r30, -0x18(r1)
		std     r31, -0x10(r1)
		lis     r11, 0x829D
		ori     r11, r11, 0x6CC8
		mtctr   r11
		bctr
	}
}
__declspec(naked) VOID FH2_FnHookFlow()   // 0x825D4EF8 "flow manager request": mflr r12 / bl 0x832FFF74 / stwu r1,-0x90(r1) / lwz r11,0(r3)
{
	__asm
	{
		mflr    r12
		mr      r7, r1
		stwu    r1, -0x60(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r12, 0x48(r1)
		mr      r6, r12
		mr      r5, r4
		mr      r4, r3
		li      r3, 5
		bl      FH2_FnNote
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r12, 0x48(r1)
		addi    r1, r1, 0x60
		lis     r10, 0x832F
		ori     r10, r10, 0xFF74
		mtctr   r10
		bctrl
		stwu    r1, -0x90(r1)
		lwz     r11, 0(r3)
		lis     r10, 0x825D
		ori     r10, r10, 0x4F08
		mtctr   r10
		bctr
	}
}
__declspec(naked) VOID FH2_FnHookMsg()   // 0x829FFB98 "start message from the host" (joiner side; needs lobby state 4): mflr r12 / bl 0x832FFF7C / stwu r1,-0xA0(r1) / mr r30,r3
{
	__asm
	{
		mflr    r12
		mr      r7, r1
		stwu    r1, -0x60(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r12, 0x48(r1)
		mr      r6, r12
		mr      r5, r4
		mr      r4, r3
		li      r3, 6
		bl      FH2_FnNote
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r12, 0x48(r1)
		addi    r1, r1, 0x60
		lis     r10, 0x832F
		ori     r10, r10, 0xFF7C
		mtctr   r10
		bctrl
		stwu    r1, -0xA0(r1)
		mr      r30, r3
		lis     r11, 0x829F
		ori     r11, r11, 0xFBA8
		mtctr   r11
		bctr
	}
}
static VOID FH2_InstallFnHooks()
{
	DWORD* a = (DWORD*)0x829E77E0; DWORD* b = (DWORD*)0x829F0EE8; DWORD* c = (DWORD*)0x829EA248;
	BOOL okA = (a[0] == 0x7D8802A6 && FH2_PW(a + 1, 0x48918791) && a[2] == 0x9421FF60 && a[3] == 0x81430028);
	BOOL okB = (b[0] == 0x7D8802A6 && FH2_PW(b + 1, 0x4890F09D) && b[2] == 0xFBC1FFE8 && b[3] == 0xFBE1FFF0);
	BOOL okC = (c[0] == 0x7D8802A6 && FH2_PW(c + 1, 0x48915D3D) && c[2] == 0xFBE1FFF0 && c[3] == 0x9421FFA0);
	if (okA) { PatchInJump(a, (DWORD)&FH2_FnHookLaunch, FALSE); FH2_FlushCode(a, 16); }
	if (okB) { PatchInJump(b, (DWORD)&FH2_FnHookDesc, FALSE); FH2_FlushCode(b, 16); }
	if (okC) { PatchInJump(c, (DWORD)&FH2_FnHookStart, FALSE); FH2_FlushCode(c, 16); }
	{   // v1.0.100: three more log-only hooks (4 = 0x829D6CB8 enter-game-flow, 5 = 0x825D4EF8 flow-manager request, 6 = 0x829FFB98 start message handler)
		DWORD* d = (DWORD*)0x829D6CB8; DWORD* f = (DWORD*)0x825D4EF8; DWORD* m = (DWORD*)0x829FFB98;
		BOOL okD = (d[0] == 0x7D8802A6 && FH2_PW(d + 1, 0x489292CD) && d[2] == 0xFBC1FFE8 && d[3] == 0xFBE1FFF0);
		BOOL okF = (f[0] == 0x7D8802A6 && FH2_PW(f + 1, 0x48D2B079) && f[2] == 0x9421FF70 && f[3] == 0x81630000);
		BOOL okM = (m[0] == 0x7D8802A6 && FH2_PW(m + 1, 0x489003E1) && m[2] == 0x9421FF60 && m[3] == 0x7C7E1B78);
		if (okD) { PatchInJump(d, (DWORD)&FH2_FnHookEnter, FALSE); FH2_FlushCode(d, 16); }
		if (okF) { PatchInJump(f, (DWORD)&FH2_FnHookFlow, FALSE); FH2_FlushCode(f, 16); }
		if (okM) { PatchInJump(m, (DWORD)&FH2_FnHookMsg, FALSE); FH2_FlushCode(m, 16); }
		FH2_Log("v1.0.100 more trace hooks: enter-game-flow(829D6CB8)=%s  flow-request(825D4EF8)=%s  start-message(829FFB98)=%s", okD ? "ON" : "SKIPPED", okF ? "ON" : "SKIPPED", okM ? "ON" : "SKIPPED");
	}
	g_FH2FnHooksInstalled = okA || okB || okC;
	FH2_Log("v1.0.99 launch-trace hooks: start-launch(829E77E0)=%s  launch-info-received(829F0EE8)=%s  start-or-wait(829EA248)=%s", okA ? "ON" : "SKIPPED", okB ? "ON" : "SKIPPED", okC ? "ON" : "SKIPPED");
}

static VOID FH2_InstallJoinWait()
{
	DWORD* p = (DWORD*)0x829F1E40;
	if (!(g_FH2JoinWait || g_FH2ForceEnter)) return;
	if ((p[0] >> 16) == 0x3D60 && g_FH2JoinWaitInstalled) return;   // v1.0.50: already patched in this game run (installed early, then again with the lobby hooks)
	if (p[0] == 0x806BBA58 && p[1] == 0x4BBD66D5 && p[2] == 0x546B063F && p[3] == 0x41820010)
	{
		PatchInJump(p, (DWORD)&FH2_JoinWaitHook, FALSE);
		FH2_FlushCode(p, 16);
		g_FH2JoinWaitInstalled = TRUE;
		FH2_Log("v1.0.98 JoinWait hook installed at 0x829F1E40.");
	}
	else
		FH2_Log("v1.0.98 JoinWait hook SKIPPED (found %08X %08X %08X %08X).", p[0], p[1], p[2], p[3]);
}

static VOID FH2_InstallLobbyHook()
{
	DWORD* p = (DWORD*)0x829E31F8;
	if (p[0] == 0x7D8802A6 && FH2_PW(p + 1, 0x4891CD79) && p[2] == 0x9421FF80 && p[3] == 0x896309B4)
	{
		PatchInJump(p, (DWORD)&FH2_LobbyHook, FALSE);
		FH2_FlushCode(p, 16);
		g_FH2LobbyHookInstalled = TRUE;
		FH2_Log("v1.0.12 lobby state hook installed at 0x829E31F8.");
	}
	else
		FH2_Log("v1.0.12 lobby state hook SKIPPED (found %08X %08X %08X %08X).", p[0], p[1], p[2], p[3]);
	FH2_InstallMeetHook();   // v1.0.55
	FH2_InstallJoinWait();   // v1.0.98
	FH2_InstallFnHooks();    // v1.0.99
}

// v1.0.13: the lobby stop that ends the free-roam invite comes from a UI message handler (0x8283BD28: r3 = screen, r4 = message id, r6 = message
// data, handled only for r4 == 0 and *(r6+0xC) == 0).  Note every call with r4 == 0 plus the first words of the message data.
BOOL g_FH2NoCancel = FALSE;
BOOL g_FH2Pad = FALSE;   // v1.0.16: word 'pad' = log controller button changes (v1.0.15 did this always and the log stopped before the error)
static volatile DWORD g_FH2MsgN = 0;
static DWORD g_FH2MsgRing[16][26];
static volatile DWORD g_FH2MsgAll = 0;
static BOOL g_FH2MsgHookInstalled = FALSE;
extern BOOL g_FH2NoCancel;
DWORD FH2_MsgNote(DWORD scr, DWORD id, DWORD r5, DWORD r6, DWORD caller, DWORD sp)
{
	g_FH2MsgAll = g_FH2MsgAll + 1;
	if (id != 0) return 0;
	DWORD n = g_FH2MsgN;
	DWORD* e = g_FH2MsgRing[n & 15];
	e[0] = GetTickCount(); e[1] = scr; e[2] = r5; e[3] = r6; e[4] = caller;
	for (int k = 0; k < 7; ++k) e[5 + k] = 0xFFFFFFFE;
	e[24] = 0xFFFFFFFE; e[25] = 0xFFFFFFFE;
	if (scr >= 0x10000 && scr < 0x9FFFFF00 && !(scr & 3) && MmIsAddressValid((PVOID)scr) && MmIsAddressValid((PVOID)(scr + 7))) { e[24] = *(volatile DWORD*)scr; e[25] = *(volatile DWORD*)(scr + 4); }   // v1.0.20: class of the dialog
	if (r6 >= 0x10000 && r6 < 0x9FFFFF00 && !(r6 & 3) && MmIsAddressValid((PVOID)r6) && MmIsAddressValid((PVOID)(r6 + 27)))
		for (int k = 0; k < 7; ++k) e[5 + k] = ((volatile DWORD*)r6)[k];
	// return addresses above the handler: words in the game's code that follow a bl
	DWORD found = 0;
	for (int k = 12; k < 24; ++k) e[k] = 0;
	for (DWORD a = sp; a < sp + 0x600 && found < 12; a += 4)
	{
		if (!MmIsAddressValid((PVOID)a)) break;
		DWORD v = *(volatile DWORD*)a;
		if (v < 0x82000100 || v >= 0x83000000 || (v & 3)) continue;
		DWORD prev = *(volatile DWORD*)(v - 4);
		if ((prev & 0xFC000003) != 0x48000001) continue;
		e[12 + found++] = v;
	}
	g_FH2MsgN = n + 1;
	// opt-in ("nocancel" in FH2Synth.txt): swallow the blank message (+0xC == 0) whose handler stops the lobby
	return 0;
}
__declspec(naked) VOID FH2_MsgHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x70(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r5, 0x48(r1)
		stw     r6, 0x4C(r1)
		stw     r7, 0x50(r1)
		stw     r12, 0x54(r1)
		mr      r7, r12
		addi    r8, r1, 0x70
		bl      FH2_MsgNote
		cmplwi  cr6, r3, 0
		bne     cr6, msg_skip
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r5, 0x48(r1)
		lwz     r6, 0x4C(r1)
		lwz     r7, 0x50(r1)
		lwz     r12, 0x54(r1)
		addi    r1, r1, 0x70
		b       msg_replay
msg_skip:
		lwz     r12, 0x54(r1)
		mtlr    r12
		addi    r1, r1, 0x70
		li      r3, 0
		blr
msg_replay:

		// the instructions this hook replaced at 0x8283BD28: mflr r12 / bl 0x832FFF88 / std r31,-0x10(r1) / stwu r1,-0x60(r1)
		lis     r10, 0x832F
		ori     r10, r10, 0xFF88
		mtctr   r10
		bctrl
		std     r31, -0x10(r1)
		stwu    r1, -0x60(r1)

		lis     r10, 0x8283
		ori     r10, r10, 0xBD38
		mtctr   r10
		bctr
	}
}

// v1.0.18: every dialog the game shows goes through the UI manager's ShowMessage method (vtable slot 0x4C = 0x82FF5588; r4 = type,
// r5 = string id, 0x14F = the 'NO NETWORK ACCESS' text).  Log each call with the call chain, so the moment the error APPEARS is known.
// (The id-0 message hooked above turned out to be what pressing OK on that dialog sends.)
static volatile DWORD g_FH2DlgN = 0;
static DWORD g_FH2DlgRing[16][64];   // v1.0.45: 20 -> 64 words per entry (deeper call chain)
VOID FH2_DlgNote(DWORD obj, DWORD a4, DWORD a5, DWORD a6, DWORD a7, DWORD a8, DWORD lr, DWORD sp)
{
	DWORD n = g_FH2DlgN;
	DWORD* e = g_FH2DlgRing[n & 15];
	e[0] = GetTickCount(); e[1] = a4; e[2] = a5; e[3] = a6; e[4] = a7; e[5] = a8; e[6] = lr;
	for (int k = 7; k < 64; ++k) e[k] = 0;
	DWORD found = 0;
	for (DWORD a = sp; a < sp + 0x1400 && found < 55; a += 4)
	{
		if (!MmIsAddressValid((PVOID)a)) break;
		DWORD v = *(volatile DWORD*)a;
		if (v < 0x82000100 || v >= 0x83000000 || (v & 3)) continue;
		DWORD prev = *(volatile DWORD*)(v - 4);
		if ((prev & 0xFC000003) != 0x48000001 && prev != 0x4E800421) continue;
		e[7 + found++] = v;
	}
	g_FH2DlgN = n + 1;
}
__declspec(naked) VOID FH2_DlgHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x80(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r5, 0x48(r1)
		stw     r6, 0x4C(r1)
		stw     r7, 0x50(r1)
		stw     r8, 0x54(r1)
		stw     r12, 0x58(r1)
		mr      r9, r12
		addi    r10, r1, 0x80
		bl      FH2_DlgNote
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r5, 0x48(r1)
		lwz     r6, 0x4C(r1)
		lwz     r7, 0x50(r1)
		lwz     r8, 0x54(r1)
		lwz     r12, 0x58(r1)
		addi    r1, r1, 0x80

		// replayed from 0x82FF5588: mflr r12 / bl 0x832FFF70 / stwu r1,-0x90(r1) / mr r31,r3
		lis     r10, 0x832F
		ori     r10, r10, 0xFF70
		mtctr   r10
		bctrl
		stwu    r1, -0x90(r1)
		mr      r31, r3

		lis     r10, 0x82FF
		ori     r10, r10, 0x5598
		mtctr   r10
		bctr
	}
}

static VOID FH2_InstallDlgHook()
{
	DWORD* p = (DWORD*)0x82FF5588;
	if (p[0] == 0x7D8802A6 && FH2_PW(p + 1, 0x4830A9E5) && p[2] == 0x9421FF70 && p[3] == 0x7C7F1B78)
	{
		PatchInJump(p, (DWORD)&FH2_DlgHook, FALSE);
		FH2_FlushCode(p, 16);
		FH2_Log("v1.0.18 dialog hook installed at 0x82FF5588.");
	}
	else
		FH2_Log("v1.0.18 dialog hook SKIPPED (found %08X %08X %08X %08X).", p[0], p[1], p[2], p[3]);
}


// v1.0.20: the error dialog is NOT shown through the ShowMessage routine above (v1.0.19 log is complete and has no such call at the
// moment it appears).  Its OK handler (0x8283BD28) belongs to two screen classes whose constructors both call the common screen base
// constructor 0x826BE720.  Log every call to that base constructor (the lr tells the class: 0x8283B798 / 0x82837A3C) with the call chain,
// so the log shows WHEN the error screen is built and by whom.
static volatile DWORD g_FH2ScrN = 0;
static DWORD g_FH2ScrRing[64][12];
// v1.0.46: make the game report the player's own level / badge / title to the title server.  The game does that (CBadgeTitleManager::UpdateServerData,
// 0x82504DD8 -> SetPlayercardInfo web call) only when a badge/title unlocks, so the server never knew anyone's level and every leaderboard row showed 1.
// Runs on the game's own thread (this hook fires when a screen is built), once, 40 s after the first connect to the title server (logon is done by then).
// The manager object is found the same way the game's UI does (0x827F7150): G=*(0x83422224); profile=*(G+0x6C); R=0x8254F878(profile); manager=R+0x3C.
extern volatile DWORD g_FH2HttpTick; extern BOOL g_FH2NoCard;
static volatile DWORD g_FH2CardDone = 0;
static VOID FH2_CardPush()
{
	if (g_FH2CardDone || g_FH2NoCard) return;
	DWORD t0 = g_FH2HttpTick;
	if (!t0) return;
	DWORD now = GetTickCount();
	if (now - t0 < 40000) return;
	static DWORD lastTry = 0, tries = 0;
	if (lastTry && now - lastTry < 5000) return;
	lastTry = now;
	if (++tries > 8) { g_FH2CardDone = 1; FH2_Log("v1.0.46 PLAYERCARD: giving up after 8 tries."); return; }
	DWORD G = *(volatile DWORD*)0x83422224;
	if (G < 0x10000 || G >= 0x9FFFFF00 || !MmIsAddressValid((PVOID)(G + 0x70))) { FH2_Log("v1.0.46 PLAYERCARD: try %u: game object not ready (G=%08X).", tries, G); return; }
	DWORD prof = *(volatile DWORD*)(G + 0x6C);
	if (prof < 0x10000 || prof >= 0x9FFFFF00 || !MmIsAddressValid((PVOID)prof)) { FH2_Log("v1.0.46 PLAYERCARD: try %u: profile not ready (G=%08X prof=%08X).", tries, G, prof); return; }
	typedef DWORD (*pCardFn)(DWORD);
	DWORD R = ((pCardFn)0x8254F878)(prof);
	if (R < 0x10000 || R >= 0x9FFFFF00 || !MmIsAddressValid((PVOID)(R + 0x40))) { FH2_Log("v1.0.46 PLAYERCARD: try %u: profile data not ready (prof=%08X R=%08X).", tries, prof, R); return; }
	DWORD mgr = R + 0x3C;
	DWORD settings = *(volatile DWORD*)mgr;
	if (settings < 0x10000 || settings >= 0x9FFFFF00) { FH2_Log("v1.0.46 PLAYERCARD: try %u: no settings yet (mgr=%08X settings=%08X).", tries, mgr, settings); return; }
	g_FH2CardDone = 1;
	FH2_Log("v1.0.46 PLAYERCARD: tick=%u calling UpdateServerData(mgr=%08X settings=%08X) G=%08X prof=%08X R=%08X", now, mgr, settings, G, prof, R);
	((pCardFn)0x82504DD8)(mgr);
	FH2_Log("v1.0.46 PLAYERCARD: UpdateServerData returned.");
}

VOID FH2_ScrNote(DWORD obj, DWORD a4, DWORD a5, DWORD a6, DWORD a7, DWORD a8, DWORD lr, DWORD sp)
{
	FH2_CardPush();
	DWORD n = g_FH2ScrN;
	DWORD* e = g_FH2ScrRing[n & 63];
	e[0] = GetTickCount(); e[1] = obj; e[2] = lr; e[3] = a7;
	for (int k = 4; k < 12; ++k) e[k] = 0;
	DWORD found = 0;
	for (DWORD a = sp; a < sp + 0x400 && found < 8; a += 4)
	{
		if (!MmIsAddressValid((PVOID)a)) break;
		DWORD v = *(volatile DWORD*)a;
		if (v < 0x82000100 || v >= 0x83000000 || (v & 3)) continue;
		DWORD prev = *(volatile DWORD*)(v - 4);
		if ((prev & 0xFC000003) != 0x48000001 && prev != 0x4E800421) continue;
		e[4 + found++] = v;
	}
	g_FH2ScrN = n + 1;
}
__declspec(naked) VOID FH2_ScrHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x80(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r5, 0x48(r1)
		stw     r6, 0x4C(r1)
		stw     r7, 0x50(r1)
		stw     r8, 0x54(r1)
		stw     r12, 0x58(r1)
		mr      r9, r12
		addi    r10, r1, 0x80
		bl      FH2_ScrNote
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r5, 0x48(r1)
		lwz     r6, 0x4C(r1)
		lwz     r7, 0x50(r1)
		lwz     r8, 0x54(r1)
		lwz     r12, 0x58(r1)
		addi    r1, r1, 0x80

		// replayed from 0x826BE720: mflr r12 / bl 0x832FFF78 / stwu r1,-0x80(r1) / mr r31,r3
		lis     r10, 0x832F
		ori     r10, r10, 0xFF78
		mtctr   r10
		bctrl
		stwu    r1, -0x80(r1)
		mr      r31, r3

		lis     r10, 0x826B
		ori     r10, r10, 0xE730
		mtctr   r10
		bctr
	}
}

static VOID FH2_InstallScrHook()
{
	DWORD* p = (DWORD*)0x826BE720;
	if (p[0] == 0x7D8802A6 && FH2_PW(p + 1, 0x48C41855) && p[2] == 0x9421FF80 && p[3] == 0x7C7F1B78)
	{
		PatchInJump(p, (DWORD)&FH2_ScrHook, FALSE);
		FH2_FlushCode(p, 16);
		FH2_Log("v1.0.20 screen constructor hook installed at 0x826BE720.");
	}
	else
		FH2_Log("v1.0.20 screen constructor hook SKIPPED (found %08X %08X %08X %08X).", p[0], p[1], p[2], p[3]);
}

// v1.0.82 DIAGNOSTIC: the extra lobby panel (the Playground map card; screen class built at 0x827CD6B8) is sometimes never built.  Screens and panels are
// built by id through 0x827C5F08 (registry, id, context).  Log every call (id, return address, call chain) so the log shows which ids a good lobby asks for
// that a blank-card lobby does not.  Read only.
static volatile DWORD g_FH2SidN = 0;
static DWORD g_FH2SidRing[64][20];
// v1.0.85: real call chain.  The words picked off the stack by scanning (the "chain:" values) include leftovers of earlier calls and are misleading.  This follows
// the frames themselves: every frame starts with its caller's stack pointer, and the return address into the caller's caller is saved 8 bytes below that.
// sp = stack pointer on entry of the hooked function.  out[0..n-1] = return addresses, nearest first (the hooked function's own return address is not included).
static VOID FH2_Unwind(DWORD sp, DWORD* out, int n)
{
	for (int i = 0; i < n; ++i) out[i] = 0;
	DWORD s = sp;
	for (int i = 0; i < n; ++i)
	{
		if ((s & 3) || s < 0x10000 || !MmIsAddressValid((PVOID)s)) break;
		DWORD nx = *(volatile DWORD*)s;
		if ((nx & 3) || nx <= s || nx - s > 0x40000 || !MmIsAddressValid((PVOID)(nx - 8))) break;
		out[i] = *(volatile DWORD*)(nx - 8);
		s = nx;
	}
}
VOID FH2_SidNote(DWORD reg, DWORD id, DWORD ctx, DWORD lr, DWORD sp)
{
	DWORD n = g_FH2SidN;
	DWORD* e = g_FH2SidRing[n & 63];
	e[0] = GetTickCount(); e[1] = id; e[2] = ctx; e[3] = lr; e[4] = reg;
	for (int k = 5; k < 20; ++k) e[k] = 0;
	FH2_Unwind(sp, &e[12], 8);   // v1.0.85
	DWORD found = 0;
	for (DWORD a = sp; a < sp + 0x400 && found < 7; a += 4)
	{
		if (!MmIsAddressValid((PVOID)a)) break;
		DWORD v = *(volatile DWORD*)a;
		if (v < 0x82000100 || v >= 0x83000000 || (v & 3)) continue;
		DWORD prev = *(volatile DWORD*)(v - 4);
		if ((prev & 0xFC000003) != 0x48000001 && prev != 0x4E800421) continue;
		e[5 + found++] = v;
	}
	g_FH2WinTick = e[0]; ++g_FH2WinSeq;   // v1.0.84
	if ((id & 0xFFFF) == 284) g_FH2PaneTick = e[0];
	if ((id & 0xFFFF) == 151) g_FH2EnterTick = e[0];
	if ((id & 0xFFFF) == 153) g_FH2Own153 = ctx;
	g_FH2SidN = n + 1;
}
__declspec(naked) VOID FH2_SidHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x80(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r5, 0x48(r1)
		stw     r12, 0x58(r1)
		mr      r6, r12
		addi    r7, r1, 0x80
		bl      FH2_SidNote
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r5, 0x48(r1)
		lwz     r12, 0x58(r1)
		addi    r1, r1, 0x80

		// replayed from 0x827C5F08: mflr r12 / bl 0x832FFF78 / stwu r1,-0x180(r1) / clrlwi r11,r4,16
		lis     r10, 0x832F
		ori     r10, r10, 0xFF78
		mtctr   r10
		bctrl
		stwu    r1, -0x180(r1)
		clrlwi  r11, r4, 16

		lis     r10, 0x827C
		ori     r10, r10, 0x5F18
		mtctr   r10
		bctr
	}
}

static VOID FH2_InstallSidHook()
{
	DWORD* p = (DWORD*)0x827C5F08;
	if (p[0] == 0x7D8802A6 && FH2_PW(p + 1, 0x48B3A06D) && p[2] == 0x9421FE80 && p[3] == 0x548B043E)
	{
		PatchInJump(p, (DWORD)&FH2_SidHook, FALSE);
		FH2_FlushCode(p, 16);
		FH2_Log("v1.0.82 screen-by-id hook installed at 0x827C5F08.");
	}
	else
		FH2_Log("v1.0.82 screen-by-id hook SKIPPED (found %08X %08X %08X %08X).", p[0], p[1], p[2], p[3]);
}

static DWORD g_FH2OsRing[16][8];
static volatile DWORD g_FH2OsRingN = 0;
static DWORD FH2_RdW(DWORD a)   // v1.0.84: read a word from the game's memory, 0xBAD0BAD0 when the address is not usable
{
	if (a < 0x10000 || a >= 0x9FFFF000 || (a & 3) || !MmIsAddressValid((PVOID)a)) return 0xBAD0BAD0;
	return *(volatile DWORD*)a;
}
VOID FH2_OsNote(DWORD self, DWORD lr)
{
	if (g_FH2InRetry) return;
	DWORD vt = 0;
	if (self >= 0x10000 && self < 0x9FFFF000 && !(self & 3) && MmIsAddressValid((PVOID)self)) vt = *(volatile DWORD*)self;
	g_FH2OsThis = self; g_FH2OsVt = vt; g_FH2OsTick = GetTickCount(); ++g_FH2OsN;
	DWORD n = g_FH2OsRingN;
	DWORD* e = g_FH2OsRing[n & 15];
	e[0] = g_FH2OsTick; e[1] = self; e[2] = lr; e[3] = vt;
	// v1.0.84: what the routine is about to call: child = *(this+0x200), sub = *(child+8) (its table), fn = *(sub+4) (the method it calls with type 2)
	DWORD child = FH2_RdW(self + 0x200);
	DWORD sub = (child == 0xBAD0BAD0) ? 0xBAD0BAD0 : FH2_RdW(child + 8);
	DWORD fn = (sub == 0xBAD0BAD0) ? 0xBAD0BAD0 : FH2_RdW(sub + 4);
	e[4] = child; e[5] = sub; e[6] = fn; e[7] = (child == 0xBAD0BAD0) ? 0xBAD0BAD0 : FH2_RdW(child);
	g_FH2OsRingN = n + 1;
	g_FH2WinTick = g_FH2OsTick; ++g_FH2WinSeq;
}
__declspec(naked) VOID FH2_OsHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x80(r1)
		stw     r3, 0x40(r1)
		stw     r12, 0x58(r1)
		mr      r4, r12
		bl      FH2_OsNote
		lwz     r3, 0x40(r1)
		lwz     r12, 0x58(r1)
		addi    r1, r1, 0x80

		// replayed from 0x82838C28: mflr r12 / bl 0x832FFF88 / std r31,-0x10(r1) / stwu r1,-0x60(r1)
		lis     r10, 0x832F
		ori     r10, r10, 0xFF88
		mtctr   r10
		bctrl
		std     r31, -0x10(r1)
		stwu    r1, -0x60(r1)

		lis     r10, 0x8283
		ori     r10, r10, 0x8C38
		mtctr   r10
		bctr
	}
}

static VOID FH2_InstallOsHook()
{
	DWORD* p = (DWORD*)0x82838C28;
	if (p[0] == 0x7D8802A6 && FH2_PW(p + 1, 0x48AC735D) && p[2] == 0xFBE1FFF0 && p[3] == 0x9421FFA0)
	{
		PatchInJump(p, (DWORD)&FH2_OsHook, FALSE);
		FH2_FlushCode(p, 16);
		FH2_Log("v1.0.83 lobby on-show hook installed at 0x82838C28.");
	}
	else
		FH2_Log("v1.0.83 lobby on-show hook SKIPPED (found %08X %08X %08X %08X).", p[0], p[1], p[2], p[3]);
}

// v1.0.84 DIAGNOSTIC: every UI event the screens fire (0x83003908: owner = r4, name = r6; the lobby on-show routine fires one with a global name) is logged
// during the 5 s after each screen request / on-show call.  Comparing a good lobby, a blank-card lobby and the "change car, B" return shows what the return does.
// Read only.  Repeats of the same event are cut after 4.
#define FH2_EV_N 256
#define FH2_EV_W 28
static DWORD g_FH2EvRing[FH2_EV_N][FH2_EV_W];
#define FH2_EV_U 20   // v1.0.85: 8 words of real call chain from here
static volatile DWORD g_FH2EvN = 0;
static VOID FH2_CopyB(DWORD a, BYTE* out, int n)
{
	for (int i = 0; i < n; ++i) out[i] = 0;
	if (a < 0x10000 || a >= 0x9FFFF000 || !MmIsAddressValid((PVOID)a) || !MmIsAddressValid((PVOID)(a + n - 1))) return;
	for (int i = 0; i < n; ++i) out[i] = ((volatile BYTE*)a)[i];
}
// v1.0.88: copy of the event owner object around +0x170..+0x200 (where the listener map at +0x180 and the target at +0x1F4 live), plus the first 8 words of
// each pointer found at +0x17C..+0x188 and of the +0x1F4 target.  Layout: [0]=tick [1]=owner [2..37]=words +0x170..+0x1FC [38+8*j..]=pointer j (0..3 = +17C/+180/+184/+188, 4 = +1F4)
#define FH2_OW_W 78
static DWORD g_FH2OwnEv[8][FH2_OW_W];
static volatile DWORD g_FH2OwnEvN = 0;
static BOOL FH2_PlausPtr(DWORD v) { return v >= 0x40000000 && v < 0x9FFFF000 && !(v & 3); }
static VOID FH2_OwnerCopy(DWORD owner, DWORD* o)
{
	o[0] = GetTickCount(); o[1] = owner;
	for (int k = 0; k < 36; ++k) o[2 + k] = (owner == 0 || owner == 0xBAD0BAD0) ? 0xBAD0BAD0 : FH2_RdW(owner + 0x170 + 4 * k);
	for (int j = 0; j < 5; ++j)
	{
		DWORD p = (j < 4) ? o[2 + (0x17C - 0x170) / 4 + j] : o[2 + (0x1F4 - 0x170) / 4];
		for (int k = 0; k < 8; ++k) o[38 + 8 * j + k] = FH2_PlausPtr(p) ? FH2_RdW(p + 4 * k) : 0xBAD0BAD0;
	}
}
VOID FH2_EvNote(DWORD r3, DWORD r4, DWORD r5, DWORD r6, DWORD lr, DWORD sp)
{
	if (g_FH2InRetry) return;
	if (r6 == 0x6173AC67 && g_FH2WinTick && (GetTickCount() - g_FH2WinTick) <= 5000)
	{
		DWORD on = g_FH2OwnEvN;
		FH2_OwnerCopy(r4, g_FH2OwnEv[on & 7]); g_FH2OwnEvN = on + 1;
	}
	DWORD now = GetTickCount();
	DWORD w = g_FH2WinTick;
	if (!w || (now - w) > 5000) return;
	static DWORD seq = 0xFFFFFFFF, key[32], cnt[32];
	if (seq != g_FH2WinSeq) { seq = g_FH2WinSeq; for (int i = 0; i < 32; ++i) { key[i] = 0; cnt[i] = 0; } }
	DWORD k = (r4 * 31) ^ (r6 * 17) ^ lr; if (!k) k = 1;
	int slot = -1;
	for (int i = 0; i < 32; ++i) { if (key[i] == k) { slot = i; break; } if (!key[i]) { key[i] = k; slot = i; break; } }
	DWORD c = 0;
	if (slot >= 0) c = ++cnt[slot];
	if (c > 4) return;
	DWORD n = g_FH2EvN;
	DWORD* e = g_FH2EvRing[n % FH2_EV_N];
	e[0] = now; e[1] = r3; e[2] = r4; e[3] = r5; e[4] = r6; e[5] = lr;
	e[6] = FH2_RdW(r4);
	BYTE b[16];
	FH2_CopyB(r6, b, 16);
	for (int i = 0; i < 4; ++i) e[7 + i] = ((DWORD)b[i * 4] << 24) | ((DWORD)b[i * 4 + 1] << 16) | ((DWORD)b[i * 4 + 2] << 8) | b[i * 4 + 3];
	e[11] = (c == 4) ? 1 : 0;
	DWORD p2 = FH2_RdW(r6);
	FH2_CopyB((p2 == 0xBAD0BAD0) ? 0 : p2, b, 16);
	for (int i = 0; i < 4; ++i) e[12 + i] = ((DWORD)b[i * 4] << 24) | ((DWORD)b[i * 4 + 1] << 16) | ((DWORD)b[i * 4 + 2] << 8) | b[i * 4 + 3];
	e[16] = w;
	e[17] = p2;
	FH2_Unwind(sp, &e[FH2_EV_U], 8);
	g_FH2EvN = n + 1;
}
__declspec(naked) VOID FH2_EvHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x90(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r5, 0x48(r1)
		stw     r6, 0x4C(r1)
		stw     r12, 0x58(r1)
		mr      r7, r12
		addi    r8, r1, 0x90
		bl      FH2_EvNote
		lwz     r12, 0x58(r1)
		mtlr    r12
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r5, 0x48(r1)
		lwz     r6, 0x4C(r1)
		addi    r1, r1, 0x90

		// replayed from 0x83003908: mr r11,r4 / mr r7,r3 / mr r3,r11 / lis r9,0x8300
		mr      r11, r4
		mr      r7, r3
		mr      r3, r11
		lis     r9, 0x8300

		lis     r10, 0x8300
		ori     r10, r10, 0x3918
		mtctr   r10
		bctr
	}
}

static VOID FH2_InstallEvHook()
{
	DWORD* p = (DWORD*)0x83003908;
	if (p[0] == 0x7C8B2378 && p[1] == 0x7C671B78 && p[2] == 0x7D635B78 && p[3] == 0x3D208300)
	{
		PatchInJump(p, (DWORD)&FH2_EvHook, FALSE);
		FH2_FlushCode(p, 16);
		FH2_Log("v1.0.84 UI event hook installed at 0x83003908.");
	}
	else
		FH2_Log("v1.0.84 UI event hook SKIPPED (found %08X %08X %08X %08X).", p[0], p[1], p[2], p[3]);
}

// v1.0.86 DIAGNOSTIC: the game's per-frame screen update (0x82FF7AC8, called with the top screen "host") walks the chain of nested screens (next = +0x94).  Each
// host with a pending request (+0xD8, state bytes at +0x28 / +0x29 of it) builds its panel through the screen manager; panel 284 (the Playground card) is built
// by that code (v1.0.85 log: real call chain 82FF7B88 < 8300713C, the same as for id 251).  A blank-card lobby never gets there.  This build remembers the top host
// (one store per frame) and logs the whole chain with the request state of every host, 0.3 / 1 / 2.6 / 8 s after the "joining session" dialog.  Read only.
// v1.0.87: the v1.0.86 log showed that the update is called with several different objects (one per layer manager); only the last one was kept.  All of them
// (up to 8, with the tick they were last seen at) are kept now.
static volatile DWORD g_FH2UiRoots[8][2];
VOID FH2_UiNote(DWORD root)
{
	if (!root) return;
	DWORD now = GetTickCount();
	int old = 0;
	for (int i = 0; i < 8; ++i)
	{
		if (g_FH2UiRoots[i][0] == root) { g_FH2UiRoots[i][1] = now; return; }
		if ((now - g_FH2UiRoots[i][1]) > (now - g_FH2UiRoots[old][1])) old = i;
	}
	g_FH2UiRoots[old][0] = root; g_FH2UiRoots[old][1] = now;
}
__declspec(naked) VOID FH2_UiHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x80(r1)
		stw     r3, 0x40(r1)
		stw     r12, 0x58(r1)
		bl      FH2_UiNote
		lwz     r3, 0x40(r1)
		lwz     r12, 0x58(r1)
		addi    r1, r1, 0x80

		// replayed from 0x82FF7AC8: mflr r12 / bl 0x832FFF70 / stwu r1,-0x90(r1) / lbz r11,0x108(r3)
		lis     r10, 0x832F
		ori     r10, r10, 0xFF70
		mtctr   r10
		bctrl
		stwu    r1, -0x90(r1)
		lbz     r11, 0x108(r3)

		lis     r10, 0x82FF
		ori     r10, r10, 0x7AD8
		mtctr   r10
		bctr
	}
}

static VOID FH2_InstallUiHook()
{
	DWORD* p = (DWORD*)0x82FF7AC8;
	if (p[0] == 0x7D8802A6 && FH2_PW(p + 1, 0x483084A5) && p[2] == 0x9421FF70 && p[3] == 0x89630108)
	{
		PatchInJump(p, (DWORD)&FH2_UiHook, FALSE);
		FH2_FlushCode(p, 16);
		FH2_Log("v1.0.86 screen update hook installed at 0x82FF7AC8.");
	}
	else
		FH2_Log("v1.0.86 screen update hook SKIPPED (found %08X %08X %08X %08X).", p[0], p[1], p[2], p[3]);
}

// v1.0.89: hook on the host base show method 0x82FF0990 (only logs the host / screen object; the lobby gate repeats the call itself, see FH2_CardRetryTick)
__declspec(naked) VOID FH2_ShowHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x80(r1)
		stw     r3, 0x40(r1)
		stw     r12, 0x58(r1)
		mr      r4, r12
		bl      FH2_ShowNote
		lwz     r3, 0x40(r1)
		lwz     r12, 0x58(r1)
		addi    r1, r1, 0x80

		// replayed from 0x82FF0990: mflr r12 / bl 0x832FFF6C / stwu r1,-0x90(r1) / lwz r11,0(r3)
		lis     r10, 0x832F
		ori     r10, r10, 0xFF6C
		mtctr   r10
		bctrl
		stwu    r1, -0x90(r1)
		lwz     r11, 0(r3)

		lis     r10, 0x82FF
		ori     r10, r10, 0x09A0
		mtctr   r10
		bctr
	}
}

static VOID FH2_InstallShowHook()
{
	DWORD* p = (DWORD*)0x82FF0990;
	if (p[0] == 0x7D8802A6 && FH2_PW(p + 1, 0x4830F5D9) && p[2] == 0x9421FF70 && p[3] == 0x81630000)
	{
		PatchInJump(p, (DWORD)&FH2_ShowHook, FALSE);
		FH2_FlushCode(p, 16);
		FH2_Log("v1.0.89 screen show hook installed at 0x82FF0990.");
	}
	else
		FH2_Log("v1.0.89 screen show hook SKIPPED (found %08X %08X %08X %08X).", p[0], p[1], p[2], p[3]);
}

// ================================================================================================================================================
// v1.0.91: DIAGNOSTIC ONLY (logs, changes nothing).  Why is the Playground card pane (screen id 284 = 0x11C) never built in a blank lobby?
// A screen asks for a child screen through 0x826C7B20(screen, id, params, 0) -> the screen's virtual slot 0x60 (= 0x827F7430 for every screen class) -> 0x82FF06F8,
// which queues the request in the screen (descriptor at +0xD8, flag byte at +0x108) unless one of its gates says no:
//   (1) the screen already has a pending request (+0x108 != 0)   (2) byte +0x4D != 0   (3) the manager's entry for the screen (index +0x10C) is in state 4 ("busy")
//   (4) the manager's screen-id lookup fails (not visible from here: seen as "QUEUE-IN with no QUEUE-OK").
// The per-frame loader 0x82FF7AC8 then builds the flagged request.  Hooks (filtered to ids 284, 251, 151, 152, 153 before anything is logged):
//   REQ       entry of 0x826C7B20  (the game asked for the screen; lr = who asked, taken straight from the link register)
//   QUEUE-IN  entry of 0x82FF06F8  (gate values read before the queue operation + what each gate would say)
//   QUEUE-OK  inside 0x82FF06F8 right after the flag byte was written (request accepted; state after the queue operation)
//   QUEUE-NO  a QUEUE-IN that never reached QUEUE-OK (rejected)
// ================================================================================================================================================
static DWORD g_FH2ReqSeq = 0, g_FH2QInCount = 0, g_FH2QOkCount = 0, g_FH2QPendId = 0, g_FH2QPendTick = 0, g_FH2QPendHost = 0, g_FH2QPendLr = 0;
static volatile DWORD g_FH2QPending = 0;
static BOOL FH2_ReqId(DWORD id)
{
	id &= 0xFFFF;
	return (id == 0x11C || id == 0xFB || id == 0x97 || id == 0x98 || id == 0x99) ? TRUE : FALSE;
}
static DWORD FH2_RdB(DWORD a)   // byte read through FH2_RdW; 0xBAD when the address is not usable
{
	DWORD w = FH2_RdW(a & ~3u);
	if (w == 0xBAD0BAD0) return 0xBAD;
	return (w >> ((3 - (a & 3)) * 8)) & 0xFF;
}
// the three gates of 0x82FF06F8, read without calling any game code
static VOID FH2_ReqGates(DWORD host, DWORD* p108, DWORD* b4d, DWORD* idx, DWORD* eltw, DWORD* busy)
{
	*p108 = FH2_RdB(host + 0x108); *b4d = FH2_RdB(host + 0x4D); *idx = FH2_RdW(host + 0x10C); *eltw = 0xBAD0BAD0; *busy = 0;
	DWORD mgr = FH2_RdW(0x83422200);
	DWORD vec = (mgr == 0xBAD0BAD0) ? 0xBAD0BAD0 : FH2_RdW(mgr + 0x3C);
	DWORD b = (vec == 0xBAD0BAD0) ? 0xBAD0BAD0 : FH2_RdW(vec);
	DWORD e = (vec == 0xBAD0BAD0) ? 0xBAD0BAD0 : FH2_RdW(vec + 4);
	if (b == 0xBAD0BAD0 || e == 0xBAD0BAD0 || *idx == 0xBAD0BAD0) return;
	DWORD cnt = (e - b) / 0x7C;
	if (*idx < cnt) { *eltw = FH2_RdW(b + *idx * 0x7C + 0xC); *busy = (*eltw == 4) ? 1 : 0; }
	else *eltw = 0xFFFFFFFF;   // no manager entry for this index
}
static VOID FH2_QFlush()   // a QUEUE-IN that never reached QUEUE-OK
{
	if (!g_FH2QPending) return;
	DWORD now = GetTickCount();
	if ((now - g_FH2QPendTick) < 100) return;
	g_FH2QPending = 0;
	FH2_Log("v1.0.91 QUEUE-NO: id=%u host=%08X lr=%08X: entered 0x82FF06F8 %ums ago but never reached the accept point (rejected by a gate or by the manager's screen-id lookup)",
		g_FH2QPendId, g_FH2QPendHost, g_FH2QPendLr, now - g_FH2QPendTick);
}
VOID FH2_ReqNote(DWORD scr, DWORD id16, DWORD lr)   // entry of 0x826C7B20 (game thread)
{
	DWORD id = id16 & 0xFFFF;
	if (!FH2_ReqId(id)) return;
	FH2_QFlush();
	DWORD now = GetTickCount();
	DWORD p108, b4d, idx, eltw, busy;
	FH2_ReqGates(scr, &p108, &b4d, &idx, &eltw, &busy);
	FH2_Log("v1.0.91 REQ #%u: sinceEnter=%dms id=%u scr=%08X vt=%08X lr=%08X pend108=%u b4d=%02X mgrIdx=%08X mgrState=%08X busy=%u cur94=%08X new98=%08X desc=%08X",
		++g_FH2ReqSeq, g_FH2EnterTick ? (int)(now - g_FH2EnterTick) : -1, id, scr, FH2_RdW(scr), lr, p108, b4d, idx, eltw, busy,
		FH2_RdW(scr + 0x94), FH2_RdW(scr + 0x98), FH2_RdW(scr + 0xD8));
}
VOID FH2_QInNote(DWORD host, DWORD id16, DWORD lr)   // entry of 0x82FF06F8 (game thread)
{
	DWORD id = id16 & 0xFFFF;
	if (!FH2_ReqId(id)) return;
	FH2_QFlush();
	DWORD now = GetTickCount();
	DWORD p108, b4d, idx, eltw, busy;
	FH2_ReqGates(host, &p108, &b4d, &idx, &eltw, &busy);
	const char* say = (p108 != 0 && p108 != 0xBAD) ? "gate 1 says NO (a request is already pending in this screen)"
		: (b4d != 0 && b4d != 0xBAD) ? "gate 2 says NO (byte +0x4D is set)"
		: busy ? "gate 3 says NO (manager entry is busy, state 4)"
		: "gates 1-3 pass (only the manager's id lookup can still refuse)";
	g_FH2QPending = 1; g_FH2QPendId = id; g_FH2QPendTick = now; g_FH2QPendHost = host; g_FH2QPendLr = lr;
	FH2_Log("v1.0.91 QUEUE-IN #%u: sinceEnter=%dms id=%u host=%08X lr=%08X pend108=%u b4d=%02X mgrIdx=%08X mgrState=%08X desc=%08X cur94=%08X new98=%08X -> %s",
		++g_FH2QInCount, g_FH2EnterTick ? (int)(now - g_FH2EnterTick) : -1, id, host, lr, p108, b4d, idx, eltw, FH2_RdW(host + 0xD8),
		FH2_RdW(host + 0x94), FH2_RdW(host + 0x98), say);
}
VOID FH2_QOkNote(DWORD host)   // inside 0x82FF06F8, right after the request flag was stored
{
	if (!g_FH2QPending) return;
	g_FH2QPending = 0; ++g_FH2QOkCount;
	DWORD desc = FH2_RdW(host + 0xD8);
	DWORD now = GetTickCount();
	FH2_Log("v1.0.91 QUEUE-OK #%u: sinceEnter=%dms id=%u host=%08X: accepted; after the queue operation pend108=%u desc=%08X (type byte +0x28=%02X) new98=%08X",
		g_FH2QOkCount, g_FH2EnterTick ? (int)(now - g_FH2EnterTick) : -1, g_FH2QPendId, host, FH2_RdB(host + 0x108), desc,
		(desc == 0xBAD0BAD0 || desc == 0) ? 0xBAD : FH2_RdB(desc + 0x28), FH2_RdW(host + 0x98));
}
__declspec(naked) VOID FH2_ReqHook()   // 0x826C7B20: mflr r12 / bl 0x832FFF88 / stwu r1,-0x90(r1) / stw r3,0xA4(r1)
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x80(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r5, 0x48(r1)
		stw     r6, 0x4C(r1)
		stw     r12, 0x58(r1)
		mr      r5, r12
		bl      FH2_ReqNote
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r5, 0x48(r1)
		lwz     r6, 0x4C(r1)
		lwz     r12, 0x58(r1)
		addi    r1, r1, 0x80

		lis     r10, 0x832F
		ori     r10, r10, 0xFF88
		mtctr   r10
		bctrl
		stwu    r1, -0x90(r1)
		stw     r3, 0xA4(r1)

		lis     r10, 0x826C
		ori     r10, r10, 0x7B30
		mtctr   r10
		bctr
	}
}
__declspec(naked) VOID FH2_QInHook()   // 0x82FF06F8: mflr r12 / bl 0x832FFF74 / stwu r1,-0x90(r1) / lbz r11,0x108(r3)
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x80(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r5, 0x48(r1)
		stw     r6, 0x4C(r1)
		stw     r12, 0x58(r1)
		mr      r5, r12
		bl      FH2_QInNote
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r5, 0x48(r1)
		lwz     r6, 0x4C(r1)
		lwz     r12, 0x58(r1)
		addi    r1, r1, 0x80

		lis     r10, 0x832F
		ori     r10, r10, 0xFF74
		mtctr   r10
		bctrl
		stwu    r1, -0x90(r1)
		lbz     r11, 0x108(r3)

		lis     r10, 0x82FF
		ori     r10, r10, 0x0708
		mtctr   r10
		bctr
	}
}
__declspec(naked) VOID FH2_QOkHook()   // 0x82FF07E0 (inside the function, r31 = host): stb r28,0x108(r31) / lis r11,0x8360 / lwz r3,-0x3CC8(r11) / bl 0x82E52030
{
	__asm
	{
		stb     r28, 0x108(r31)
		stwu    r1, -0x80(r1)
		mr      r3, r31
		bl      FH2_QOkNote
		addi    r1, r1, 0x80

		lis     r11, 0x835F
		ori     r11, r11, 0xC338
		lwz     r3, 0(r11)
		lis     r10, 0x82E5
		ori     r10, r10, 0x2030
		mtctr   r10
		bctrl

		lis     r10, 0x82FF
		ori     r10, r10, 0x07F0
		mtctr   r10
		bctr
	}
}
static VOID FH2_InstallRequestHooks()
{
	// v1.0.92: the 0x826C7B20 request hook of v1.0.91 never fired (the game calls the screen's virtual slot 0x60 directly), so it is no longer installed
	DWORD* b = (DWORD*)0x82FF06F8;
	if (b[0] == 0x7D8802A6 && FH2_PW(b + 1, 0x4830F879) && b[2] == 0x9421FF70 && b[3] == 0x89630108)
	{
		PatchInJump(b, (DWORD)&FH2_QInHook, FALSE);
		FH2_FlushCode(b, 16);
		FH2_Log("v1.0.91 queue-in hook installed at 0x82FF06F8.");
	}
	else
		FH2_Log("v1.0.91 queue-in hook SKIPPED (found %08X %08X %08X %08X).", b[0], b[1], b[2], b[3]);
	DWORD* c = (DWORD*)0x82FF07E0;
	if (c[0] == 0x9B9F0108 && c[1] == 0x3D608360 && c[2] == 0x806BC338 && c[3] == 0x4BE61845)
	{
		PatchInJump(c, (DWORD)&FH2_QOkHook, FALSE);
		FH2_FlushCode(c, 16);
		FH2_Log("v1.0.91 queue-ok hook installed at 0x82FF07E0.");
	}
	else
		FH2_Log("v1.0.91 queue-ok hook SKIPPED (found %08X %08X %08X %08X).", c[0], c[1], c[2], c[3]);
}

// ================================================================================================================================================
// v1.0.90: blank Playground card = the lobby screen's "card needs filling" flag.
// Findings (static analysis of the retail game, v1.0.89 logs): the lobby screen object (vtable 0x82070394) fills the card (class text, mode text, mode icon) in
// 0x82842F38 from the playlist data of the lobby connection (conn = *(screen+0x188), playlist = conn+0x1B4, mode nibble = low nibble of byte +0x693 of it, >= 8 means
// "not known yet").  A byte at screen+0x394 says "fill needed": the constructor sets it to 1; the per-frame update (0x82860878) fills when it is set and the playlist
// is known, then clears it and refreshes the display; the activate method (0x82860140, runs when the screen is shown) fills unconditionally and clears it.
// Theory: when activate runs before the playlist is known, the card is filled with empty values and the flag is cleared, so nothing ever fills it again.  Coming back
// from "change car" activates a new lobby screen later, with the data present.
// This build (1) logs every fill (FILL) and, for 12 s after each "joining session" dialog, the state of the lobby screen twice a second (LOB), and
// (2) with ini CardRearm = true sets the flag back to 1 once per lobby screen, from the game's own per-frame update, when a Playground host lobby still has no card
// panel request 1.5 s after entering, the on-show call has happened (so it is an entry, not a return from change car), the flag is already 0 and the playlist is known.
// The game's own update then fills the card again.  Nothing else is changed.
// ================================================================================================================================================
#define FH2_LOBBY_VT 0x82070394
static volatile DWORD g_FH2LobScr = 0;
static DWORD g_FH2LobFirst = 0, g_FH2LobLogTick = 0, g_FH2LobRearmObj = 0, g_FH2LobFills = 0, g_FH2LobFillBad = 0, g_FH2LobFillTick = 0, g_FH2LobFillObj = 0;
static BOOL FH2_LobOk(DWORD o)
{
	return o >= 0x10000 && o < 0x9FFFF000 && !(o & 3) && MmIsAddressValid((PVOID)o) && MmIsAddressValid((PVOID)(o + 0x398)) && *(volatile DWORD*)o == FH2_LOBBY_VT;
}
// playlist state of the lobby connection of a lobby screen: returns the connection (or 0), fills the bytes and the "known" verdict
static DWORD FH2_LobPlaylist(DWORD o, DWORD* b692, DWORD* b693, DWORD* w694, DWORD* known, DWORD* type)
{
	*b692 = *b693 = *w694 = 0xBAD0BAD0; *known = 0; *type = 0xBAD0BAD0;
	DWORD con = FH2_RdW(o + 0x188);
	if (con == 0xBAD0BAD0 || con < 0x10000 || !MmIsAddressValid((PVOID)(con + 0x1D8)) || !MmIsAddressValid((PVOID)(con + 0x850))) return 0;
	DWORD w = FH2_RdW(con + 0x1B4 + 0x690);
	*type = FH2_RdW(con + 0x28);
	*w694 = FH2_RdW(con + 0x1B4 + 0x694);
	if (w == 0xBAD0BAD0) return con;
	*b692 = (w >> 8) & 0xFF; *b693 = w & 0xFF;
	*known = ((w & 0xF) < 8) ? 1 : 0;   // the game skips the fill while this signed nibble is negative
	return con;
}
// ================================================================================================================================================
// v1.0.92: CardShow.  v1.0.91 showed (10 of 10 Playground lobbies): the card is visible exactly when the lobby screen's FIRST update still sees the lobby connection in
// state 0 (connecting).  Then the screen's update asks for the "connecting" dialog (popup row 0x23 = screen id 284) and, when that dialog closes, its handler (0x82851CF0)
// fires the UI event SHOW_GAMEINFOBOX on the lobby screen - that event reveals the game info box (the card: picture, class, mode text).  The other place that fires
// it is the lobby screen's activate method (0x82860140, runs on the return from change car).  With a fast server the connection is already up when the lobby screen
// first updates (state != 0, type 7, playlist known), so the dialog is never requested, nothing fires the event and the card stays hidden.
// With ini CardShow = true this build fires the same event itself, with the game's own two calls (0x83001F18 hashes the name, 0x82FEAAF8 sends it to the screen), once or
// twice per lobby screen, from the game's own per-frame update, when ALL of these are true: Playground lobby (type 7/8, the test the game's activate makes), playlist known,
// no 284 request since entering (otherwise the game fires the event itself), the on-show call happened since entering (an entry, not a return from change car), and 1.5 s
// (second shot 3.5 s) have passed.  Nothing else is touched.
// ================================================================================================================================================
static DWORD g_FH2CsObj = 0, g_FH2CsShots = 0, g_FH2CsOk = 0;
static BOOL FH2_CsReady()   // verify the three game addresses once before ever calling them
{
	if (g_FH2CsOk) return g_FH2CsOk == 1;
	DWORD* nm = (DWORD*)0x8206FE34;      // "SHOW_GAMEINFOBOX"
	DWORD* hf = (DWORD*)0x83001F18;      // name hash: lbz r11,0(r3) / li r9,0 / li r10,0 / cmplwi r11,0
	DWORD* ev = (DWORD*)0x82FEAAF8;      // fire UI event by hash: mflr r12 / bl / std r31 / stwu
	BOOL ok = MmIsAddressValid(nm) && MmIsAddressValid(hf) && MmIsAddressValid(ev) &&
		nm[0] == 0x53484F57 && nm[1] == 0x5F47414D && nm[2] == 0x45494E46 && nm[3] == 0x4F424F58 && ((BYTE*)nm)[16] == 0 &&
		hf[0] == 0x89630000 && hf[1] == 0x39200000 && ev[0] == 0x7D8802A6 && ev[2] == 0xFBE1FFF0;
	g_FH2CsOk = ok ? 1 : 2;
	FH2_Log("v1.0.92 CardShow: game addresses %s (name %08X %08X %08X %08X, hash fn %08X %08X, event fn %08X %08X %08X).", ok ? "verified" : "NOT as expected - CardShow disabled",
		nm[0], nm[1], nm[2], nm[3], hf[0], hf[1], ev[0], ev[1], ev[2]);
	return ok;
}
static VOID FH2_CardShowTick(DWORD o, int age, DWORD con, DWORD type, DWORD known, BOOL paneSince, BOOL osSince)
{
	if (g_FH2CsObj != o) { g_FH2CsObj = o; g_FH2CsShots = 0; }
	if (g_FH2CsShots >= 2) return;
	if (!con || (type != 7 && type != 8) || !known) return;
	if (paneSince) { g_FH2CsShots = 2; return; }          // the connecting dialog was requested: the game fires the event itself when it closes
	if (!osSince) return;                                 // no on-show since entering: a return from change car, whose activate fires the event itself
	if (age < (g_FH2CsShots ? 3500 : 1500) || age > 10000) return;
	if (!FH2_CsReady()) { g_FH2CsShots = 2; return; }
	DWORD st = FH2_RdW(con + 0x144);
	DWORD h = ((DWORD(*)(const char*))0x83001F18)((const char*)0x8206FE34);
	((VOID(*)(DWORD, DWORD))0x82FEAAF8)(o, h);
	++g_FH2CsShots;
	FH2_Log("v1.0.92 CARDSHOW: shot %u sinceEnter=%dms scr=%08X conn=%08X type=%d state144=%08X hash=%08X: fired SHOW_GAMEINFOBOX (no 284 request since entering, on-show seen, playlist known)",
		g_FH2CsShots, age, o, con, (int)type, st, h);
}
VOID FH2_LobNote(DWORD o)   // per frame, at the entry of the lobby screen's update (game thread)
{
	FH2_QFlush();
	if (!FH2_LobOk(o)) return;
	DWORD now = GetTickCount();
	if (g_FH2LobScr != o)
	{
		g_FH2LobScr = o; g_FH2LobFirst = now; g_FH2LobLogTick = 0;
		FH2_Log("v1.0.90 LOB: lobby screen object %08X seen first (sinceEnter=%dms)", o, g_FH2EnterTick ? (int)(now - g_FH2EnterTick) : -1);
	}
	DWORD enter = g_FH2EnterTick;
	if (!enter) return;
	int age = (int)(now - enter);
	if (age < 0 || age > 12000) return;
	DWORD b692, b693, w694, known, type;
	DWORD con = FH2_LobPlaylist(o, &b692, &b693, &w694, &known, &type);
	DWORD flag = *(volatile BYTE*)(o + 0x394);
	DWORD pane = g_FH2PaneTick, os = g_FH2OsTick;
	BOOL paneSince = (pane && (LONG)(pane - enter) >= 0);
	BOOL osSince = (os && (LONG)(os - enter) >= 0);
	if ((now - g_FH2LobLogTick) >= 500)
	{
		g_FH2LobLogTick = now;
		FH2_Log("v1.0.90 LOB: sinceEnter=%dms scr=%08X flag394=%u dirty180=%02X conn=%08X type=%d plist692=%02X 693=%02X 694=%08X known=%u fills=%u lastFill=%dms(bad=%u) pane=%u onshow=%u st144=%08X",
			age, o, flag, *(volatile BYTE*)(o + 0x180), con, (int)type, b692, b693, w694, known, g_FH2LobFills,
			g_FH2LobFillTick ? (int)(now - g_FH2LobFillTick) : -1, g_FH2LobFillBad, paneSince ? 1 : 0, osSince ? 1 : 0, con ? FH2_RdW(con + 0x144) : 0xBAD0BAD0);
	}
	if (g_FH2CardShow) FH2_CardShowTick(o, age, con, type, known, paneSince, osSince);
	if (!g_FH2CardRearm || g_FH2LobRearmObj == o) return;
	if (age < 1500 || age > 10000) return;
	if (!con || type != 7 || *(volatile BYTE*)(con + 0x1D1) != 0) return;   // Playground host lobby only
	if (paneSince) { g_FH2LobRearmObj = o; return; }                  // the card panel was requested: a good lobby
	if (!osSince) return;                                             // no on-show call since entering: a return from change car, not an entry
	if (flag != 0 || !known) return;                                  // still waiting for the game's own fill / for the playlist data
	g_FH2LobRearmObj = o;
	*(volatile BYTE*)(o + 0x394) = 1;
	FH2_Log("v1.0.90 REARM: sinceEnter=%dms scr=%08X: no card panel request, fill flag was 0 and the playlist is known (692=%02X 693=%02X 694=%08X): flag set to 1", age, o, b692, b693, w694);
}
VOID FH2_FillNote(DWORD o, DWORD lr)   // at the entry of the card fill 0x82842F38
{
	DWORD now = GetTickCount();
	DWORD b692 = 0xBAD0BAD0, b693 = 0xBAD0BAD0, w694 = 0xBAD0BAD0, known = 0, type = 0xBAD0BAD0, con = 0;
	if (FH2_LobOk(o)) con = FH2_LobPlaylist(o, &b692, &b693, &w694, &known, &type);
	++g_FH2LobFills; g_FH2LobFillTick = now; g_FH2LobFillBad = known ? 0 : 1; g_FH2LobFillObj = o;
	FH2_Log("v1.0.90 FILL: tick=%u sinceEnter=%dms scr=%08X lr=%08X (828602C8=activate, 828610AC=update) flag394=%u conn=%08X type=%d plist692=%02X 693=%02X 694=%08X known=%u",
		now, g_FH2EnterTick ? (int)(now - g_FH2EnterTick) : -1, o, lr, FH2_LobOk(o) ? (DWORD)*(volatile BYTE*)(o + 0x394) : 0xEE, con, (int)type, b692, b693, w694, known);
}
__declspec(naked) VOID FH2_LobUpdHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x80(r1)
		stw     r3, 0x40(r1)
		stw     r4, 0x44(r1)
		stw     r5, 0x48(r1)
		stw     r6, 0x4C(r1)
		stw     r7, 0x50(r1)
		stw     r8, 0x54(r1)
		stw     r12, 0x58(r1)
		stw     r9, 0x5C(r1)
		bl      FH2_LobNote
		lwz     r3, 0x40(r1)
		lwz     r4, 0x44(r1)
		lwz     r5, 0x48(r1)
		lwz     r6, 0x4C(r1)
		lwz     r7, 0x50(r1)
		lwz     r8, 0x54(r1)
		lwz     r12, 0x58(r1)
		lwz     r9, 0x5C(r1)
		addi    r1, r1, 0x80

		// replayed from 0x82860878: mflr r12 / bl 0x832FFF64 / stwu r1,-0xb0(r1) / li r23,0
		lis     r10, 0x832F
		ori     r10, r10, 0xFF64
		mtctr   r10
		bctrl
		stwu    r1, -0xb0(r1)
		li      r23, 0

		lis     r10, 0x8286
		ori     r10, r10, 0x0888
		mtctr   r10
		bctr
	}
}
__declspec(naked) VOID FH2_FillHook()
{
	__asm
	{
		mflr    r12
		stwu    r1, -0x80(r1)
		stw     r3, 0x40(r1)
		stw     r12, 0x58(r1)
		mr      r4, r12
		bl      FH2_FillNote
		lwz     r3, 0x40(r1)
		lwz     r12, 0x58(r1)
		addi    r1, r1, 0x80

		// replayed from 0x82842F38: mflr r12 / bl 0x832FFF78 / stwu r1,-0xb0(r1) / mr r29,r3
		lis     r10, 0x832F
		ori     r10, r10, 0xFF78
		mtctr   r10
		bctrl
		stwu    r1, -0xb0(r1)
		mr      r29, r3

		lis     r10, 0x8284
		ori     r10, r10, 0x2F48
		mtctr   r10
		bctr
	}
}
static VOID FH2_InstallLobbyScreenHooks()
{
	DWORD* p = (DWORD*)0x82860878;
	if (p[0] == 0x7D8802A6 && FH2_PW(p + 1, 0x48A9F6E9) && p[2] == 0x9421FF50 && p[3] == 0x3AE00000 && p[4] == 0x7C7F1B78)
	{
		PatchInJump(p, (DWORD)&FH2_LobUpdHook, FALSE);
		FH2_FlushCode(p, 16);
		FH2_Log("v1.0.90 lobby screen update hook installed at 0x82860878 (CardRearm=%d).", g_FH2CardRearm ? 1 : 0);
	}
	else
		FH2_Log("v1.0.90 lobby screen update hook SKIPPED (found %08X %08X %08X %08X %08X).", p[0], p[1], p[2], p[3], p[4]);
	DWORD* q = (DWORD*)0x82842F38;
	if (q[0] == 0x7D8802A6 && FH2_PW(q + 1, 0x48ABD03D) && q[2] == 0x9421FF50 && q[3] == 0x7C7D1B78 && q[4] == 0x80630188)
	{
		PatchInJump(q, (DWORD)&FH2_FillHook, FALSE);
		FH2_FlushCode(q, 16);
		FH2_Log("v1.0.90 card fill hook installed at 0x82842F38.");
	}
	else
		FH2_Log("v1.0.90 card fill hook SKIPPED (found %08X %08X %08X %08X %08X).", q[0], q[1], q[2], q[3], q[4]);
}

static VOID FH2_OwnerLog(const char* tag, DWORD* o)
{
	FH2_Log("v1.0.88 OWNER %s tick=%u sinceEnter=%dms owner=%08X vt=%08X", tag, o[0], g_FH2EnterTick ? (int)(o[0] - g_FH2EnterTick) : -1, o[1], FH2_RdW(o[1]));
	for (int r = 0; r < 3; ++r)
	{
		DWORD* w = &o[2 + 12 * r];
		FH2_Log("v1.0.88 OWNER   +%03X: %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X", 0x170 + 48 * r, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11]);
	}
	static const char* nm[5] = { "+17C", "+180", "+184", "+188", "+1F4" };
	for (int j = 0; j < 5; ++j)
	{
		DWORD p = (j < 4) ? o[2 + (0x17C - 0x170) / 4 + j] : o[2 + (0x1F4 - 0x170) / 4];
		DWORD* w = &o[38 + 8 * j];
		if (w[0] == 0xBAD0BAD0 && w[1] == 0xBAD0BAD0) continue;
		FH2_Log("v1.0.88 OWNER   [%s]=%08X -> %08X %08X %08X %08X %08X %08X %08X %08X", nm[j], p, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
	}
}
static VOID FH2_HostChain(DWORD h);
static VOID FH2_HostSnap(DWORD ms)
{
	DWORD now = GetTickCount();
	for (int r = 0; r < 8; ++r)
	{
		DWORD h = g_FH2UiRoots[r][0];
		if (!h || (now - g_FH2UiRoots[r][1]) > 1000) continue;
		FH2_Log("v1.0.87 HOSTS +%ums root[%d]=%08X", ms, r, h);
		FH2_HostChain(h);
	}
}
static VOID FH2_HostChain(DWORD h)
{
	for (int i = 0; i < 10 && h && h != 0xBAD0BAD0; ++i)
	{
		DWORD vt = FH2_RdW(h);
		if (vt == 0xBAD0BAD0) { FH2_Log("v1.0.87 HOSTS   host[%d] %08X is not readable", i, h); break; }
		DWORD cur = FH2_RdW(h + 0x94), pend = FH2_RdW(h + 0x98), a0 = FH2_RdW(h + 0xA0), flag = FH2_RdW(h + 0x108);
		DWORD c10 = FH2_RdW(h + 0x10C), c11 = FH2_RdW(h + 0x110), desc = FH2_RdW(h + 0xD8);
		DWORD st = FH2_RdW(desc == 0xBAD0BAD0 ? 0 : desc + 0x28);
		DWORD d[12];
		for (int k = 0; k < 12; ++k) d[k] = (desc == 0 || desc == 0xBAD0BAD0) ? 0xBAD0BAD0 : FH2_RdW(desc + 4 * k);
		FH2_Log("v1.0.87 HOSTS   host[%d] %08X vt=%08X cur(+94)=%08X pend(+98)=%08X +A0=%08X flag(+108)=%02X +10C=%08X +110=%08X req(+D8)=%08X state(+28/+29)=%02X/%02X",
			i, h, vt, cur, pend, a0, flag >> 24, c10, c11, desc, st >> 24, (st >> 16) & 0xFF);
		FH2_Log("v1.0.87 HOSTS   host[%d] req words: %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X", i, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11]);
		h = cur;
	}
}

static VOID FH2_InstallMsgHook()
{
	DWORD* p = (DWORD*)0x8283BD28;
	if (p[0] == 0x7D8802A6 && FH2_PW(p + 1, 0x48AC425D) && p[2] == 0xFBE1FFF0 && p[3] == 0x9421FFA0)
	{
		PatchInJump(p, (DWORD)&FH2_MsgHook, FALSE);
		FH2_FlushCode(p, 16);
		g_FH2MsgHookInstalled = TRUE;
		FH2_Log("v1.0.13 UI message hook installed at 0x8283BD28.");
	}
	else
		FH2_Log("v1.0.13 UI message hook SKIPPED (found %08X %08X %08X %08X).", p[0], p[1], p[2], p[3]);
}

// v1.0.5: the game's online manager (global pointer at 0x8344DB78) keeps its state in the word at +8.  2 = an operation timed out,
// 6 = "cannot connect to Xbox Live" (shows the NO NETWORK ACCESS popup).  Log every change so the log shows what the game decided and when.
// v1.0.31: snapshots of the stunt-start loading screen (ctor 828109D8, 0x5A0 bytes), its dialog data (id 0x4E) and the in-event screen (ctor 827F58E0, 0x3B8 bytes)
static DWORD g_SnapObj = 0, g_SnapT0 = 0, g_SnapDlg = 0, g_SnapStage = 0;
static DWORD g_SnapObj2 = 0, g_SnapT2 = 0, g_SnapStage2 = 0;

// ---------------------------------------------------------------------------------------------------------------------------------------
// (the broadcast info block is 0x58 bytes at CConsole+0x2C in the retail build; the 97-byte ConsoleInfo message = 105-byte datagram in the P2P logs)
// v1.0.36: console flags / game arbiter / starting grid.  READ-ONLY poll from the existing 20 ms thread (no code hooks, nothing is called in
// the game).  Static analysis of the beta build (symbols) matched to the retail image shows that the 3-player co-op start is gated by
// per-console flag words that every console broadcasts (CConsole::BroadcastConsoleInfo, flags at CConsole+0x24, second word at +0x28):
//   0x01/0x02 render-ready, 0x08 session host, 0x10 GAME ARBITER (sends the start message, broadcasts the starting grid), 0x200 has the grid.
// SyncStartingGrid waits until CConsoleManager::AllConsolesHaveGrid (0x8254F0E8) is true: the local console has 0x200 AND every console with
// 0x02 also has 0x200.  The arbiter is elected by UpdateGameArbiterStatus (0x827703C0): lowest XUID among the ready consoles.
// Retail addresses: console manager pointer at 0x83429C74 (+0x18 local CConsole, +0x0C std::map head node, value at node+0x10);
// lobby object pointer at 0x8344DA70 (+0xB0C race synchronisation manager: +0x0C state, +0x04 start time).
static BOOL FH2_GdRead(DWORD a, DWORD* out)
{
	if (a < 0x10000 || a >= 0x9FFFFF00 || (a & 3)) return FALSE;
	if (!MmIsAddressValid((PVOID)a) || !MmIsAddressValid((PVOID)(a + 3))) return FALSE;
	*out = *(volatile DWORD*)a;
	return TRUE;
}
static DWORD g_gdHead = 0;
static BOOL FH2_GdIsNil(DWORD node)   // v1.0.40: the sentinel IS the map's head node (leaves and the root's parent point at it).  v1.0.40's log showed the
{                                      // _Isnil byte of a REAL node is non-zero in this build, so the byte test made every walk end at once (mapcons=0).
	if (node < 0x10000 || node >= 0x9FFFFF00) return TRUE;
	return node == g_gdHead;
}
static DWORD FH2_GdSucc(DWORD node, DWORD head)   // in-order successor, like the iterator ++ the game uses
{
	DWORD right = 0, left = 0, parent = 0;
	if (!FH2_GdRead(node + 8, &right)) return head;
	if (!FH2_GdIsNil(right))
	{
		node = right;
		for (int k = 0; k < 40; ++k)
		{
			if (!FH2_GdRead(node, &left)) return head;
			if (FH2_GdIsNil(left)) break;
			node = left;
		}
		return node;
	}
	for (int k = 0; k < 40; ++k)
	{
		if (!FH2_GdRead(node + 4, &parent)) return head;
		if (FH2_GdIsNil(parent)) return parent;
		if (!FH2_GdRead(parent + 8, &right)) return head;
		if (node != right) return parent;
		node = parent;
	}
	return head;
}
static int FH2_GdName(DWORD f, CHAR* out, int cap)
{
	int p = 0;
	p += sprintf_s(out + p, cap - p, "%s%s%s%s%s", (f & 1) ? "R1 " : "", (f & 2) ? "R2 " : "", (f & 8) ? "HOST " : "", (f & 0x10) ? "ARB " : "", (f & 0x200) ? "GRID" : "");
	DWORD other = f & ~(DWORD)(1 | 2 | 8 | 0x10 | 0x200);
	if (other) p += sprintf_s(out + p, cap - p, " +%X", other);
	return p;
}
// v1.0.40: best-effort player identity.  The 0x58-byte info block each console broadcasts (CConsole+0x2C) should hold its XUID; the layout is
// not verified, so look for the first 64-bit value whose high word starts with 0x0009 (XUID of a real profile) and report its LOW word.
// A guess, so the GRID INFO line (whole block) is still written once per console to confirm it by hand.
static DWORD FH2_GdXuidLo(DWORD con)
{
	for (DWORD o = 0; o + 8 <= 0x58; o += 4)
	{
		DWORD hi = 0, lo = 0;
		if (FH2_GdRead(con + 0x2C + o, &hi) && (hi & 0xFFFF0000) == 0x00090000 && FH2_GdRead(con + 0x2C + o + 4, &lo)) return lo;
	}
	return 0;
}
#define FH2_GD_MAX 8
static VOID FH2_GridDiag(DWORD now)
{
	// v1.0.40: v1.0.36-38 only walked the map of REMOTE consoles and logged "cons=0" the whole time (the local console is kept separately at
	// manager+0x18, outside the map, and the game reads its flags directly).  Now: local flags read directly, the map size and a raw dump of the
	// manager are logged, and the all-grid / arbiter logic follows the game's own functions (local console + every console in the map).
	static DWORD sig[8 + FH2_GD_MAX * 3];
	static BOOL sigInit = FALSE;
	static DWORD lastLog = 0, lastSize = 0xFFFFFFFF, lastFail = 0, failN = 0;
	static DWORD seen[24];
	static DWORD seenN = 0;
	static BOOL armed = FALSE;
	if (!armed) { armed = TRUE; FH2_Log("v1.0.40 GRID armed: console-state poll is running (tick=%u)", now); }
	DWORD mgr = 0, local = 0, head = 0, node = 0, size = 0xFFFFFFFF, lf1 = 0, lf2 = 0;
#define FH2_GD_FAIL(step) { if (failN < 3 || (DWORD)(now - lastFail) >= 30000) { ++failN; lastFail = now; FH2_Log("v1.0.40 GRID unreadable: step=%d mgr=%08X local=%08X head=%08X", step, mgr, local, head); } return; }
	if (!FH2_GdRead(0x83429C74, &mgr) || mgr < 0x10000) FH2_GD_FAIL(1)
	if (!FH2_GdRead(mgr + 0x18, &local) || !FH2_GdRead(mgr + 0x0C, &head) || head < 0x10000) FH2_GD_FAIL(2)
	if (!FH2_GdRead(head, &node)) FH2_GD_FAIL(3)
	g_gdHead = head;
	FH2_GdRead(mgr + 0x10, &size);
	if (local >= 0x10000) { FH2_GdRead(local + 0x24, &lf1); FH2_GdRead(local + 0x28, &lf2); }

	DWORD cp[FH2_GD_MAX], f1[FH2_GD_MAX], f2[FH2_GD_MAX], xl[FH2_GD_MAX], n = 0;
	for (int guard = 0; guard < 40 && node != head && n < FH2_GD_MAX; ++guard)
	{
		if (FH2_GdIsNil(node)) break;
		DWORD con = 0, a = 0, b = 0;
		if (FH2_GdRead(node + 0x10, &con) && con >= 0x10000 && FH2_GdRead(con + 0x24, &a) && FH2_GdRead(con + 0x28, &b))
		{
			cp[n] = con; f1[n] = a; f2[n] = b; xl[n] = FH2_GdXuidLo(con); ++n;
		}
		node = FH2_GdSucc(node, head);
	}
	DWORD xlLocal = (local >= 0x10000) ? FH2_GdXuidLo(local) : 0;

	// race synchronisation manager (start time / state)
	DWORD lobby = 0, rsm = 0, rsmState = 0xFFFFFFFF, rsmStart = 0;
	if (FH2_GdRead(0x8344DA70, &lobby) && lobby >= 0x10000 && FH2_GdRead(lobby + 0xB0C, &rsm) && rsm >= 0x10000)
	{
		if (!FH2_GdRead(rsm + 0x0C, &rsmState)) rsmState = 0xFFFFFFFE;
		FH2_GdRead(rsm + 0x04, &rsmStart);
	}

	// the game's own logic: arbiter = any console (local first, then the map) with 0x10; AllConsolesHaveGrid (retail 0x8254F0E8) =
	// local has 0x200 AND every console in the map that has 0x02 also has 0x200
	DWORD nArb = (lf1 & 0x10) ? 1 : 0, blocker = 0;
	BOOL all = TRUE;
	for (DWORD i = 0; i < n; ++i) if (f1[i] & 0x10) ++nArb;
	if (!(lf1 & 0x200)) { all = FALSE; blocker = 1; }   // 1 = the local console itself has no grid yet
	for (DWORD i = 0; i < n && all; ++i)
		if ((f1[i] & 2) && !(f1[i] & 0x200)) { all = FALSE; blocker = cp[i]; }

	DWORD cur[8 + FH2_GD_MAX * 3];
	memset(cur, 0, sizeof(cur));
	cur[0] = n; cur[1] = local; cur[2] = rsmState; cur[3] = size; cur[4] = lf1; cur[5] = lf2; cur[6] = mgr; cur[7] = head;
	for (DWORD i = 0; i < n; ++i) { cur[8 + i * 3] = cp[i]; cur[9 + i * 3] = f1[i]; cur[10 + i * 3] = f2[i] ^ (xl[i] * 31); }
	BOOL changed = !sigInit || memcmp(cur, sig, sizeof(cur)) != 0;
	BOOL periodic = (n >= 1 || (size != 0xFFFFFFFF && size > 0) || lf1 != 0) && (DWORD)(now - lastLog) >= 5000;
	if (!changed && !periodic) return;

	// line 1: local console + manager
	FH2_Log("v1.0.40 GRID %s tick=%u mgr=%08X head=%08X size=%d mapcons=%u LOCAL con=%08X x=%08X f=%08X/%08X arb=%u allGrid=%d blocker=%s rsm=%08X st=%d start=%d",
		changed ? "CHANGE" : "STATE", now, mgr, head, (int)size, n, local, xlLocal, lf1, lf2, nArb, all ? 1 : 0,
		(blocker == 0) ? "-" : (blocker == 1 ? "LOCAL" : "REMOTE"), rsm, (int)rsmState, (int)rsmStart);

	// line 2: the consoles in the map
	if (n > 0)
	{
		CHAR line[460]; int p = 0;
		p += sprintf_s(line + p, sizeof(line) - p, "v1.0.40 GRID MAP tick=%u |", now);
		for (DWORD i = 0; i < n && p < (int)sizeof(line) - 95; ++i)
		{
			CHAR nm[48]; FH2_GdName(f1[i], nm, sizeof(nm));
			p += sprintf_s(line + p, sizeof(line) - p, " [%s%s con=%08X x=%08X f=%08X/%08X %s]", (cp[i] == local) ? "LOCAL" : "remote", (cp[i] == blocker) ? " BLOCKER" : "", cp[i], xl[i], f1[i], f2[i], nm);
		}
		FH2_Log("%s", line);
	}
	memcpy(sig, cur, sizeof(sig)); sigInit = TRUE; lastLog = now;

	// raw dump of the manager object whenever its map size changes (and once at the start): proves the layout when the walk finds nothing
	if (size != lastSize)
	{
		lastSize = size;
		CHAR hx[300]; int q = 0;
		for (DWORD o = 0; o < 0x40 && q < (int)sizeof(hx) - 12; o += 4)
		{
			DWORD w = 0;
			if (FH2_GdRead(mgr + o, &w)) q += sprintf_s(hx + q, sizeof(hx) - q, "%08X ", w);
			else q += sprintf_s(hx + q, sizeof(hx) - q, "???????? ");
		}
		FH2_Log("v1.0.40 GRID MGR size=%d mgr(+00..3C): %s", (int)size, hx);
		DWORD hw[4] = { 0, 0, 0, 0 };
		FH2_GdRead(head, &hw[0]); FH2_GdRead(head + 4, &hw[1]); FH2_GdRead(head + 8, &hw[2]); FH2_GdRead(head + 12, &hw[3]);
		FH2_Log("v1.0.40 GRID HEAD head=%08X: %08X %08X %08X %08X  (first node=%08X nil=%d)", head, hw[0], hw[1], hw[2], hw[3], hw[0], FH2_GdIsNil(hw[0]) ? 1 : 0);
	}

	// first sight of a console: its broadcast info block (0x58 bytes at +0x2C), once, to tell the consoles apart (local console included)
	DWORD allc[FH2_GD_MAX + 1]; DWORD na = 0;
	if (local >= 0x10000) allc[na++] = local;
	for (DWORD i = 0; i < n; ++i) if (cp[i] != local) allc[na++] = cp[i];
	for (DWORD i = 0; i < na; ++i)
	{
		BOOL known = FALSE;
		for (DWORD k = 0; k < seenN && k < 24; ++k) if (seen[k] == allc[i]) known = TRUE;
		if (known) continue;
		seen[seenN % 24] = allc[i]; ++seenN;
		CHAR hx[240]; int q = 0;
		for (DWORD o = 0; o < 0x58 && q < (int)sizeof(hx) - 12; o += 4)
		{
			DWORD w = 0;
			if (FH2_GdRead(allc[i] + 0x2C + o, &w)) q += sprintf_s(hx + q, sizeof(hx) - q, "%08X ", w);
			else q += sprintf_s(hx + q, sizeof(hx) - q, "???????? ");
		}
		FH2_Log("v1.0.40 GRID INFO con=%08X %s info(+2C): %s", allc[i], (allc[i] == local) ? "LOCAL" : "remote", hx);
	}
}

// ===== v1.0.51: lobby view (ini LobbyView = true, needs Log = true) ==========================================================================
// Read-only.  Runs on the poll thread, only reads memory (every address is checked with MmIsAddressValid, no game function is called).
// What it shows: the lobby "info" block (byte +6 = lobby phase: the game's lobby screen says "Waiting for players to join" for phase 5 and counts
// down for phase 4), the lobby object, and the party members the game counts.  A line is written whenever one of these changes, and at least
// every 10 s.  Run it ALONE in a Pro lobby and again with a second player in the lobby: the difference is what starts the series.
static BOOL FH2_LvOk(DWORD p, DWORD len)
{
    return p >= 0x10000 && p < 0x9FFFFF00 && MmIsAddressValid((PVOID)p) && MmIsAddressValid((PVOID)(p + len - 1));
}
// Follows a tiny getter without running it (v1.0.52: small interpreter).  Understands lwz, addi/li, mr (or rX,rY,rY), cmplwi/cmpwi, conditional
// branches on cr6/cr0 (eq/ne/lt/gt/le/ge), plain b (forward/back), blr.  Up to 48 steps.  Anything else -> FALSE (nothing is ever executed).
static BOOL FH2_LvGetter(DWORD fn, DWORD obj, DWORD* out, DWORD* firstWord)
{
    DWORD r[32]; for (int k = 0; k < 32; ++k) r[k] = 0;
    r[3] = obj;
    DWORD pc = fn; int cmpL = 0, cmpE = 1, cmpG = 0;   // result of the last compare (unsigned/signed treated alike for 0 compares)
    if (FH2_LvOk(fn, 4)) *firstWord = *(volatile DWORD*)fn;
    for (int step = 0; step < 48; ++step)
    {
        if (!FH2_LvOk(pc, 4)) return FALSE;
        DWORD ins = *(volatile DWORD*)pc;
        DWORD op = ins >> 26, rd = (ins >> 21) & 31, ra = (ins >> 16) & 31;
        LONG d = (LONG)(SHORT)(ins & 0xFFFF);
        if (ins == 0x4E800020) { *out = r[3]; return TRUE; }
        if (op == 32)   // lwz rD,d(rA)
        {
            DWORD a = (ra ? r[ra] : 0) + (DWORD)d;
            if (!FH2_LvOk(a, 4)) return FALSE;
            r[rd] = *(volatile DWORD*)a; pc += 4; continue;
        }
        if (op == 14) { r[rd] = (ra ? r[ra] : 0) + (DWORD)d; pc += 4; continue; }      // addi / li
        if (op == 24 && ins == 0x60000000) { pc += 4; continue; }                       // nop
        if (op == 31 && ((ins >> 1) & 0x3FF) == 444)   // or rA,rS,rB  (mr)  (rd field = rS, ra field = rA, rb = bits 11..15)
        {
            DWORD rb = (ins >> 11) & 31;
            r[ra] = r[rd] | r[rb];
            if (ins & 1) { cmpL = ((LONG)r[ra] < 0); cmpE = (r[ra] == 0); cmpG = (!cmpL && !cmpE); }
            pc += 4; continue;
        }
        if (op == 10 || op == 11)   // cmplwi / cmpwi  (compare rA with immediate)
        {
            DWORD v = r[ra], im = (op == 10) ? (ins & 0xFFFF) : (DWORD)d;
            if (op == 10) { cmpL = (v < im); cmpE = (v == im); cmpG = (v > im); }
            else { cmpL = ((LONG)v < (LONG)im); cmpE = (v == im); cmpG = ((LONG)v > (LONG)im); }
            pc += 4; continue;
        }
        if (op == 16)   // bc BO,BI,target (relative)
        {
            DWORD bo = (ins >> 21) & 31, bi = (ins >> 16) & 31;
            int cond = 0;
            switch (bi & 3) { case 0: cond = cmpL; break; case 1: cond = cmpG; break; case 2: cond = cmpE; break; default: return FALSE; }
            int take = ((bo & 8) ? cond : !cond);
            if ((bo & 0x14) == 0x14) take = 1;
            pc = take ? (pc + (DWORD)(LONG)(SHORT)(ins & 0xFFFC)) : pc + 4;
            continue;
        }
        if (op == 19 && ((ins >> 1) & 0x3FF) == 16)   // bclr (blelr, bnelr ...): conditional blr
        {
            DWORD bo = (ins >> 21) & 31, bi = (ins >> 16) & 31;
            int cond = 0;
            switch (bi & 3) { case 0: cond = cmpL; break; case 1: cond = cmpG; break; case 2: cond = cmpE; break; default: return FALSE; }
            int take = ((bo & 8) ? cond : !cond);
            if ((bo & 0x14) == 0x14) take = 1;
            if (take) { *out = r[3]; return TRUE; }
            pc += 4; continue;
        }
        if (op == 18 && !(ins & 1)) { pc = (ins & 2) ? (ins & 0x03FFFFFC) : pc + (DWORD)(((LONG)(ins << 6) >> 6) & ~3); continue; }   // b
        return FALSE;
    }
    return FALSE;
}
static VOID FH2_LobbyViewSample(DWORD now)
{
    if (!g_FH2LobbyView) return;
    static DWORD lastSig = 0, lastLog = 0;
    static LONG lines = 0;
    if (lines >= 4000) return;   // v1.0.54: was 300, which ran out during a long session

    DWORD con = *(volatile DWORD*)0x8344DA70, mgr = *(volatile DWORD*)0x8344DB78;
    DWORD L = 0, X = 0, info = 0, w28 = 0, w70 = 0, fn28 = 0, fn70 = 0;
    DWORD sig = 0x811C9DC5;
    if (FH2_LvOk(con, 0x980)) L = *(volatile DWORD*)(con + 0x97C);

    DWORD S = 0x8342BE6C, vt = 0, s30 = 0, s34 = 0;
    if (FH2_LvOk(S, 4)) vt = *(volatile DWORD*)S;
    if (FH2_LvOk(S, 0x38)) { s30 = *(volatile DWORD*)(S + 0x30); s34 = *(volatile DWORD*)(S + 0x34); }
    if (vt && FH2_LvOk(vt, 0x78))
    {
        fn28 = *(volatile DWORD*)(vt + 0x28);
        if (FH2_LvGetter(fn28, S, &X, &w28) && X && FH2_LvOk(X, 4))
        {
            DWORD vt2 = *(volatile DWORD*)X;
            if (FH2_LvOk(vt2, 0x74))
            {
                fn70 = *(volatile DWORD*)(vt2 + 0x70);
                FH2_LvGetter(fn70, X, &info, &w70);
            }
        }
    }

    DWORD iw[12] = { 0 }, lw[16] = { 0 };
    BOOL haveInfo = (info && FH2_LvOk(info, 0x30));
    BOOL haveL = (L && FH2_LvOk(L, 0x40));
    if (haveInfo) for (int i = 0; i < 12; ++i) { iw[i] = *(volatile DWORD*)(info + i * 4); sig = (sig ^ iw[i]) * 16777619u; }
    if (haveL) { for (int i = 0; i < 16; ++i) lw[i] = *(volatile DWORD*)(L + i * 4); sig = (sig ^ lw[1]) * 16777619u; }

    // v1.0.53: the connection object's session fields (+0x28 session state, +0x10C player count the lobby screen uses, +0x158 host flag, +0x1B4.. settings)
    DWORD cw[8] = { 0 }, sw[16] = { 0 };
    BOOL haveCon = FH2_LvOk(con, 0x200);
    if (haveCon)
    {
        cw[0] = *(volatile DWORD*)(con + 0x28); cw[1] = *(volatile DWORD*)(con + 0x2C); cw[2] = *(volatile DWORD*)(con + 0x30);
        cw[3] = *(volatile DWORD*)(con + 0x10C); cw[4] = *(volatile DWORD*)(con + 0x114); cw[5] = *(volatile DWORD*)(con + 0x158);
        cw[6] = *(volatile DWORD*)(con + 0x974); cw[7] = *(volatile DWORD*)(con + 0x97C);
        for (int i = 0; i < 16; ++i) sw[i] = *(volatile DWORD*)(con + 0x1B4 + i * 4);
        for (int i = 0; i < 6; ++i) sig = (sig ^ cw[i]) * 16777619u;
        for (int i = 0; i < 16; ++i) sig = (sig ^ sw[i]) * 16777619u;
    }
    DWORD n = 0xFFFFFFFF, mb = 0;
    if (FH2_LvOk(mgr, 0x84))
    {
        mb = *(volatile DWORD*)(mgr + 0x7C);
        DWORD me = *(volatile DWORD*)(mgr + 0x80);
        n = (me >= mb) ? ((me - mb) / 4) : 0xFFFFFFFF;
        sig = (sig ^ n) * 16777619u;
    }
    DWORD mp[8] = { 0 }, mr[8] = { 0 };
    if (n != 0xFFFFFFFF && n <= 8 && FH2_LvOk(mb, n * 4 + 4))
    {
        for (DWORD i = 0; i < n; ++i)
        {
            mp[i] = *(volatile DWORD*)(mb + i * 4);
            if (FH2_LvOk(mp[i], 0x90)) mr[i] = *(volatile BYTE*)(mp[i] + 0x7C);
            sig = (sig ^ mp[i] ^ (mr[i] << 24)) * 16777619u;
        }
    }

    if (sig == lastSig && (now - lastLog) < 10000)
        return;
    lastSig = sig;
    lastLog = now;
    ++lines;
    FH2_Log("v1.0.51 LOBBY: tick=%u phase(info+6)=%d info+7=%d info=%08X L=%08X L.type=%d members=%d chain: S+30=%08X S+34=%08X X=%08X vf28=%08X(w=%08X) vf70=%08X(w=%08X)",
        now, haveInfo ? (int)((iw[1] >> 8) & 0xFF) : -1, haveInfo ? (int)(iw[1] & 0xFF) : -1, info, L, haveL ? (int)lw[1] : -1, (int)n, s30, s34, X, fn28, w28, fn70, w70);
    if (!haveInfo)
    {
        DWORD f28[6] = { 0 }, f70[6] = { 0 };
        if (fn28 && FH2_LvOk(fn28, 24)) for (int k = 0; k < 6; ++k) f28[k] = *(volatile DWORD*)(fn28 + k * 4);
        if (fn70 && FH2_LvOk(fn70, 24)) for (int k = 0; k < 6; ++k) f70[k] = *(volatile DWORD*)(fn70 + k * 4);
        FH2_Log("v1.0.50 LOBBY:   no info block; vf28 code: %08X %08X %08X %08X %08X %08X  vf70 code: %08X %08X %08X %08X %08X %08X",
            f28[0], f28[1], f28[2], f28[3], f28[4], f28[5], f70[0], f70[1], f70[2], f70[3], f70[4], f70[5]);
    }
    if (haveCon)
    {
        FH2_Log("v1.0.53 LOBBY:   con: +28(session state)=%u +2C=%08X +30=%08X +10C(player count)=%u +114=%08X +158(host)=%02X +974=%08X +97C=%08X",
            cw[0], cw[1], cw[2], cw[3], cw[4], cw[5] >> 24, cw[6], cw[7]);
        FH2_Log("v1.0.53 LOBBY:   settings(con+1B4..): %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X",
            sw[0], sw[1], sw[2], sw[3], sw[4], sw[5], sw[6], sw[7], sw[8], sw[9], sw[10], sw[11], sw[12], sw[13], sw[14], sw[15]);
    }
    if (haveInfo)
        FH2_Log("v1.0.51 LOBBY:   info words: %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X",
            iw[0], iw[1], iw[2], iw[3], iw[4], iw[5], iw[6], iw[7], iw[8], iw[9], iw[10], iw[11]);
    if (haveL)
        FH2_Log("v1.0.51 LOBBY:   lobby words: %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X",
            lw[0], lw[1], lw[2], lw[3], lw[4], lw[5], lw[6], lw[7], lw[8], lw[9], lw[10], lw[11], lw[12], lw[13], lw[14], lw[15]);
    for (DWORD i = 0; i < n && i < 8; ++i)
    {
        if (FH2_LvOk(mp[i], 0x90))
        {
            volatile DWORD* m = (volatile DWORD*)mp[i];
            FH2_Log("v1.0.51 LOBBY:   member %u obj=%08X ready(+7C)=%u id words(+20..+3C): %08X %08X %08X %08X %08X %08X %08X %08X", i, mp[i], mr[i],
                m[0x20 / 4], m[0x24 / 4], m[0x28 / 4], m[0x2C / 4], m[0x30 / 4], m[0x34 / 4], m[0x38 / 4], m[0x3C / 4]);
        }
        else
            FH2_Log("v1.0.51 LOBBY:   member %u slot=%08X not readable", i, mp[i]);
    }
}

// v1.0.53 EXPERIMENT (ini SoloForce = true): the lobby screen says "Waiting for players" while the session's player count (con+0x10C) is 1 or less and
// moves on above 1.  When this console is the host (con+0x158 != 0) and the count is exactly 1, this writes 2 (at most every 500 ms, at most 60 times).
static VOID FH2_SoloForce(DWORD now)
{
    if (!g_FH2SoloForce) return;
    static DWORD last = 0; static LONG writes = 0;
    if (writes >= 60 || (last && (now - last) < 500)) return;
    DWORD con = *(volatile DWORD*)0x8344DA70;
    if (!FH2_LvOk(con, 0x200)) return;
    volatile BYTE* host = (volatile BYTE*)(con + 0x158);
    volatile DWORD* cnt = (volatile DWORD*)(con + 0x10C);
    DWORD st = *(volatile DWORD*)(con + 0x28);
    if (*host != 0 && *cnt == 1 && st != 0)
    {
        last = now; ++writes;
        *cnt = 2;
        FH2_Log("v1.0.53 SOLOFORCE: con+0x10C 1 -> 2 (session state %u, write %d)", st, (int)writes);
    }
}

// v1.0.54 EXPERIMENT (ini SoloPulse = true, needs Log = true): the 60 s start timer of a Pro lobby is armed when the session player count (con+0x10C)
// goes from 1 to 2, and it keeps running when that second player leaves again (seen with a real helper: join, leave after 20 s, the series started alone and then
// looped on its own).  This recreates that moment without a helper: when this console is host in the waiting lobby (session state 7, con+0x2C == 4,
// count == 1) for 4 seconds, the count is set to 2 for ~100 ms and then put back to 1.  If the start sequence does not begin (con+0x2C leaves 4), it
// tries again every 20 s, at most 4 times per lobby.  Every step is logged with "v1.0.54 PULSE".

// v1.0.60: what happens to the AI drivers.  The log of the first AI test shows the 5 AI players (count 1 -> 6) leaving again after ~18 s of the countdown.
// This notes every change of the lobby's max-players / max-AI bytes (+0x1D0 / +0x1D1) and the player count (+0x10C) with the time ("v1.0.60 AI:"), and
// with ini AiKeep = true writes the last non-zero max-AI value back if something resets it to 0 while the host waits (experiment).
// ===================================================================================================================================================
// v1.0.52 RACE RESULT REPORT.  The score probe of v1.0.51 showed that the game keeps one "score metric" per car (drivatars included) in the CScoreManager:
//   +0x30 xuid (u64, 0 for a drivatar)  +0x48 race time (double)  +0x70 best lap (double)  +0x8C place  +0xA8 status (1 = finished)
//   name: *(*(metric+0x28)+4) points at the UTF-16 text ("(CPU) Angela K" for a drivatar; humans are named by their xuid on the server)
// The CScoreManager singleton is at 0x83446B2C, its metric vectors at +0x728 / +0x738.  When the cars have finished (or nothing changed for a few seconds
// after the first finisher) this reads all cars (memory reads only, every pointer checked, inside __try), writes one "v1.0.50 RESULT" line per car to the
// log and sends the table to the title server (HTTP POST /fh2report on the server's game port, from its own small thread; the game is not touched).
// FH2Revival.ini  ReportResults = false  switches the sending off.
extern BOOL g_FH2NoReport;
extern DWORD g_FH2RealIp;
static BOOL FH2_V52_PtrOk(DWORD p, DWORD len)
{
	if (p < 0x10000 || p >= 0x9FFF0000 || (p & 3)) return FALSE;
	if (!MmIsAddressValid((PVOID)p)) return FALSE;
	if (len > 1 && !MmIsAddressValid((PVOID)(p + len - 1))) return FALSE;
	return TRUE;
}
static double FH2_V52_Dbl(DWORD a)
{
	union { DWORD w[2]; double d; } u;
	u.w[0] = *(volatile DWORD*)a; u.w[1] = *(volatile DWORD*)(a + 4);
	return u.d;
}
// first run of at least 3 printable UTF-16 (big endian) characters in [b, b+len) -> UTF-8 in out; returns the number of bytes (0 = none)
static int FH2_V52_Text(const BYTE* b, DWORD len, CHAR* out, int cap)
{
	for (DWORD i = 0; i + 8 <= len; i += 2)
	{
		DWORD j = i; int n = 0, alpha = 0, chars = 0;
		while (j + 2 <= len && chars < 30)
		{
			DWORD u = ((DWORD)b[j] << 8) | b[j + 1];
			if (u < 0x20 || u == 0x7F || (u >= 0x80 && u < 0xA0) || u >= 0x250) break;
			if ((u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z') || u >= 0xC0) alpha++;
			if (u < 0x80) { if (n + 1 >= cap) break; out[n++] = (CHAR)u; }
			else { if (n + 2 >= cap) break; out[n++] = (CHAR)(0xC0 | (u >> 6)); out[n++] = (CHAR)(0x80 | (u & 0x3F)); }
			j += 2; chars++;
		}
		if (chars >= 3 && alpha >= 2) { out[n] = 0; return n; }
		n = 0;
	}
	out[0] = 0;
	return 0;
}
struct FH2V52Row { DWORD x1, x2; DWORD place, status; double t, b; CHAR name[64]; };
static FH2V52Row g_FH2V52Rows[16];
static int g_FH2V52N = 0;
static CHAR g_FH2V52Post[3000];
static DWORD g_FH2V52PostLen = 0;
static volatile LONG g_FH2V52Busy = 0;
static int g_FH2V52Sent = 0;
static int FH2_V52_Collect(DWORD* out, int cap, DWORD* mgrOut)
{
	DWORD mgr = *(volatile DWORD*)0x83446B2C;
	*mgrOut = mgr;
	if (!FH2_V52_PtrOk(mgr, 0x760)) return 0;
	int n = 0;
	for (int v = 0; v < 2; ++v)
	{
		DWORD vb = *(volatile DWORD*)(mgr + (v ? 0x738 : 0x728)), ve = *(volatile DWORD*)(mgr + (v ? 0x738 : 0x728) + 4);
		if (!FH2_V52_PtrOk(vb, 4) || ve < vb || ve - vb > 64) continue;
		for (DWORD e = vb; e < ve && n < cap; e += 4)
		{
			DWORD m = *(volatile DWORD*)e;
			if (!FH2_V52_PtrOk(m, 0xB0)) continue;
			BOOL dup = FALSE; for (int i = 0; i < n; ++i) if (out[i] == m) dup = TRUE;
			if (!dup) out[n++] = m;
		}
	}
	return n;
}
static DWORD FH2_V52_Thread(LPVOID)
{
	__try
	{
		DWORD ip = g_FH2RealIp;
		if (ip)
		{
			SOCKET so = NetDll_socket(XNCALLER_TITLE, AF_INET, SOCK_STREAM, IPPROTO_TCP);
			if (so != INVALID_SOCKET)
			{
				BOOL insecure = TRUE;   // same option the game's own sockets get (a TCP connection to a non-Microsoft address)
				NetDll_setsockopt(XNCALLER_TITLE, so, SOL_SOCKET, 0x5801, (const char*)&insecure, sizeof(BOOL));
				DWORD ms = 4000;
				NetDll_setsockopt(XNCALLER_TITLE, so, SOL_SOCKET, 0x1005, (const char*)&ms, 4);   // SO_SNDTIMEO
				NetDll_setsockopt(XNCALLER_TITLE, so, SOL_SOCKET, 0x1006, (const char*)&ms, 4);   // SO_RCVTIMEO
				SOCKADDR_IN to; ZeroMemory(&to, sizeof(to));
				to.sin_family = AF_INET; to.sin_addr.S_un.S_addr = ip; to.sin_port = 81;   // big endian console: the number is already in network order = port 81 (the game's own port)
				int rc = NetDll_connect(XNCALLER_TITLE, so, (const sockaddr*)&to, sizeof(to));
				if (rc == 0)
				{
					int sent = NetDll_send(XNCALLER_TITLE, so, g_FH2V52Post, (int)g_FH2V52PostLen, 0);
					CHAR rb[160]; int got = NetDll_recv(XNCALLER_TITLE, so, rb, sizeof(rb), 0);
					FH2_Log("v1.0.50 REPORT: sent %d of %u bytes to the server, reply %d bytes", sent, g_FH2V52PostLen, got);
				}
				else
					FH2_Log("v1.0.50 REPORT: connect to the server failed (wsa %d)", NetDll_WSAGetLastError());
				NetDll_closesocket(XNCALLER_TITLE, so);
			}
			else FH2_Log("v1.0.50 REPORT: socket failed (wsa %d)", NetDll_WSAGetLastError());
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER) { }
	InterlockedExchange(&g_FH2V52Busy, 0);
	return 0;
}
// reads every car and (unless switched off) starts the sender thread
static VOID FH2_V52_Report(DWORD* list, int n, DWORD mgr, int fin)
{
	g_FH2V52N = 0;
	for (int i = 0; i < n && g_FH2V52N < 16; ++i)
	{
		DWORD m = list[i];
		if (!FH2_V52_PtrOk(m, 0xB0)) continue;
		FH2V52Row& r = g_FH2V52Rows[g_FH2V52N++];
		r.x1 = *(volatile DWORD*)(m + 0x30); r.x2 = *(volatile DWORD*)(m + 0x34);
		r.place = *(volatile BYTE*)(m + 0x8C); r.status = *(volatile BYTE*)(m + 0xA8);
		r.t = FH2_V52_Dbl(m + 0x48); r.b = FH2_V52_Dbl(m + 0x70);
		r.name[0] = 0;
		DWORD p1 = *(volatile DWORD*)(m + 0x28);
		if (FH2_V52_PtrOk(p1, 8))
		{
			DWORD p2 = *(volatile DWORD*)(p1 + 4);
			if (FH2_V52_PtrOk(p2, 0x40)) FH2_V52_Text((const BYTE*)p2, 0x40, r.name, sizeof(r.name));
		}
		if (!(r.t > 0.0 && r.t < 36000.0)) r.t = 0.0;
		if (!(r.b > 0.0 && r.b < 36000.0)) r.b = 0.0;
	}
	g_FH2V52Sent++;
	FH2_Log("v1.0.50 RESULT ---- report %d: %d cars, %d finished (score manager %08X) ----", g_FH2V52Sent, g_FH2V52N, fin, mgr);
	CHAR body[2600]; int bl = 0;
	bl += sprintf_s(body + bl, sizeof(body) - bl, "FH2R1\n");
	for (int i = 0; i < g_FH2V52N; ++i)
	{
		const FH2V52Row& r = g_FH2V52Rows[i];
		FH2_Log("v1.0.50 RESULT  place=%u status=%u xuid=%08X%08X time=%.3f best=%.3f name='%s'", r.place, r.status, r.x1, r.x2, r.t, r.b, r.name);
		if (bl < (int)sizeof(body) - 160)
			bl += sprintf_s(body + bl, sizeof(body) - bl, "C|%u|%08X%08X|%u|%.3f|%.3f|%s\n", r.place, r.x1, r.x2, r.status, r.t, r.b, r.name);
	}
	if (g_FH2NoReport || g_FH2V52N < 2) return;
	if (InterlockedCompareExchange(&g_FH2V52Busy, 1, 0) != 0) { FH2_Log("v1.0.50 REPORT: previous report still being sent, this one is only logged"); return; }
	g_FH2V52PostLen = (DWORD)sprintf_s(g_FH2V52Post, sizeof(g_FH2V52Post),
		"POST /fh2report HTTP/1.1\r\nHost: fh2\r\nX-Method: FH2Report\r\nX-ClassName: FH2Revival\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", bl, body);
	ThreadMe((LPTHREAD_START_ROUTINE)FH2_V52_Thread);
}
static int g_FH2V52LastFin = 0, g_FH2V52Reports = 0;
static DWORD g_FH2V52Next = 0, g_FH2V52Due = 0, g_FH2V52LastSig = 0, g_FH2V52DueSig = 0;
static VOID FH2_V52_Watch(DWORD now)
{
	if (now < g_FH2V52Next) return;
	g_FH2V52Next = now + 500;
	if (g_FH2V52Reports >= 200) return;
	DWORD mgr = 0, list[24];
	int n = FH2_V52_Collect(list, 24, &mgr);
	if (n < 2) { g_FH2V52LastFin = 0; g_FH2V52Due = 0; g_FH2V52LastSig = 0; return; }
	int fin = 0; DWORD sig = 0;
	for (int i = 0; i < n; ++i)
		if (*(volatile BYTE*)(list[i] + 0xA8) == 1)
		{
			fin++;
			sig ^= *(volatile DWORD*)(list[i] + 0x4C) + (DWORD)i * 7919 + *(volatile DWORD*)(list[i] + 0x48);
		}
	if (fin == 0) { g_FH2V52LastFin = 0; g_FH2V52Due = 0; g_FH2V52LastSig = 0; return; }
	if (fin != g_FH2V52LastFin || sig != g_FH2V52LastSig)
	{   // another car finished (or a new race with new times): report once the numbers have settled
		g_FH2V52LastFin = fin; g_FH2V52LastSig = sig; g_FH2V52Due = now + (fin >= n ? 1500 : 5000);
		return;
	}
	if (g_FH2V52Due && now >= g_FH2V52Due)
	{
		g_FH2V52Due = 0; g_FH2V52Reports++;
		FH2_V52_Report(list, n, mgr, fin);
	}
}

static VOID FH2_AiWatch(DWORD now)
{
    static DWORD lastSig = 0xFFFFFFFF, lastLog = 0; static LONG logged = 0; static BYTE want = 0;
    static DWORD seenGen = 0; BOOL noteReset = (seenGen != g_FH2NoteGen);   // v1.0.79: a new title start (the plugin stays loaded across relaunches)
    if (noteReset) { seenGen = g_FH2NoteGen; logged = 0; lastSig = 0xFFFFFFFF; lastLog = 0; want = 0; }
    DWORD con = *(volatile DWORD*)0x8344DA70;
    static BOOL hadCon = FALSE;
    if (!FH2_LvOk(con, 0x200)) { if (hadCon && logged < 900) { ++logged; FH2_Log("v1.0.64 AI: lobby object is gone (pointer=%08X)", con); } hadCon = FALSE; lastSig = 0xFFFFFFFF; return; }
    hadCon = TRUE;
    DWORD b1d0 = *(volatile BYTE*)(con + 0x1D0), b1d1 = *(volatile BYTE*)(con + 0x1D1);
    DWORD cnt = *(volatile DWORD*)(con + 0x10C), t28 = *(volatile DWORD*)(con + 0x28), t2c = *(volatile DWORD*)(con + 0x2C), t30 = *(volatile DWORD*)(con + 0x30);
    DWORD host = *(volatile BYTE*)(con + 0x158);
    if (b1d1 != 0 && b1d1 < 16) want = (BYTE)b1d1;
    // v1.0.78: the write-back below is OFF.  It never fired in any log since v1.0.62, and with server v82 (Playground sends MaxAIPlayers 0) it turned the
    // 0 back into the last non-zero value it had seen (7, the hub default) and filled Playground lobbies with 7 bots.  The server's value now stays as it is.
    if (false && g_FH2AiKeep && want && b1d1 == 0 && host && t28 == 7)
    {
        *(volatile BYTE*)(con + 0x1D1) = want;
        if (logged < 900) { ++logged; FH2_Log("v1.0.60 AI: max-AI byte (+1D1) was reset to 0 -> written back %u (count=%u state=%u +2C=%u +30=%u)", (DWORD)want, cnt, t28, t2c, t30); }
        b1d1 = want;
    }
    // v1.0.62: the v1.0.61 version called the game's own player-counting function from this background thread.  That walks the game's player list while the
    // game thread changes it, and it froze the console when a singleplayer car spawned (log: humans=-1 right before the freeze).  Only plain memory reads here now.
    DWORD n1 = 0, n2 = 0, nAI = 0; (void)n1; (void)n2; (void)nAI;
    {   // v1.0.64: note calls of RemoveAllLocalAIPlayers
        static DWORD seenBlock = 0;
        if (noteReset) seenBlock = 0;
        DWORD nb = g_FH2AiBlockN;
        if (nb != seenBlock && logged < 900)
        {
            seenBlock = nb; ++logged;
            DWORD k = (nb < 8) ? nb : 8;
            FH2_Log("v1.0.64 AI: RemoveAllLocalAIPlayers calls=%u skipped=%u  last: caller=%08X type/state/skip/host=%08X  (count=%u state=%u +2C=%u +30=%u)", nb, g_FH2AiBlockSkipped,
                k ? g_FH2AiBlockLr[k - 1] : 0, k ? g_FH2AiBlockState[k - 1] : 0, cnt, t28, t2c, t30);
        }
    }
    {   // v1.0.65: write the noted KickPlayer / OnRemovePlayer calls
        static DWORD seenKick = 0;
        if (noteReset) seenKick = 0;
        DWORD nk = g_FH2KickN;
        while (seenKick < nk && seenKick < 96 && logged < 900)
        {
            DWORD* e = g_FH2KickRec[seenKick];
            ++logged;
            FH2_Log("v1.0.78 AI: %s caller=%08X isAI=%u status(+6)=%u skipped=%u  lobby type=%u +2C=%u host=%u count=%u flag=%u  (n=%u)",
                (e[0] & 0xFF) == 1 ? "KickPlayer" : ((e[0] & 0xFF) == 3 ? "RemovePlayer" : "OnRemovePlayer"), e[1], (e[0] >> 16) & 0xFF, e[0] >> 24, (e[0] >> 8) & 1, e[2] >> 16, (e[2] >> 8) & 0xFF, e[2] & 1, e[3] & 0xFFFF, e[3] >> 16, seenKick + 1);
            if ((e[0] & 0xFF) == 3 && ((e[0] >> 16) & 0xFF) == 1 && logged < 900)
            {
                DWORD* c = g_FH2KickChain[seenKick];
                ++logged;
                FH2_Log("v1.0.78 AI: RemovePlayer chain(n=%u): %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X", seenKick + 1,
                    c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15], c[16], c[17], c[18], c[19]);
            }
            ++seenKick;
        }
    }
    {   // v1.0.68: bots counted as "in game"
        static DWORD seenForce = 0;
        if (noteReset) seenForce = 0;
        DWORD nf = g_FH2InGameForced;
        if (nf != seenForce && logged < 900) { seenForce = nf; ++logged; FH2_Log("v1.0.78 AI: bots set to status 4 (in game) so far: %u  (count=%u state=%u +2C=%u)", nf, cnt, t28, t2c); }
    }
    {   // v1.0.69: state trail + predicate statistics
        static DWORD seenTrail = 0, lastPred = 0;
        if (noteReset) { seenTrail = 0; lastPred = 0; }
        DWORD nt = g_FH2TrailN;
        while (seenTrail < nt && seenTrail < 96 && logged < 900)
        {
            ++logged;
            FH2_Log("v1.0.69 TRAIL #%u: tick=%u next-state requested by %08X", seenTrail + 1, g_FH2Trail[seenTrail][0], g_FH2Trail[seenTrail][1]);
            ++seenTrail;
        }
        DWORD pc = g_FH2PredCalls;
        static DWORD predLines = 0;
        if (noteReset) predLines = 0;
        if (pc != lastPred && logged < 900 && predLines < 8)
        {
            lastPred = pc; ++logged; ++predLines;
            FH2_Log("v1.0.78 AI: in-game test calls=%u  human by status 0..7: %u %u %u %u %u %u %u %u   AI by status: %u %u %u %u %u %u %u %u", pc,
                g_FH2PredStat[0][0], g_FH2PredStat[0][1], g_FH2PredStat[0][2], g_FH2PredStat[0][3], g_FH2PredStat[0][4], g_FH2PredStat[0][5], g_FH2PredStat[0][6], g_FH2PredStat[0][7],
                g_FH2PredStat[1][0], g_FH2PredStat[1][1], g_FH2PredStat[1][2], g_FH2PredStat[1][3], g_FH2PredStat[1][4], g_FH2PredStat[1][5], g_FH2PredStat[1][6], g_FH2PredStat[1][7]);
        }
    }
    {   // v1.0.71: ready-to-return test
        static DWORD lastReady = 0, readyLines = 0;
        if (noteReset) { lastReady = 0; readyLines = 0; }
        DWORD nr = g_FH2ReadyCalls;
        if (nr != lastReady && logged < 900 && readyLines < 40 && (nr - lastReady >= 6 || nr < 12))
        { lastReady = nr; ++logged; ++readyLines; FH2_Log("v1.0.78 AI: ready-to-return test calls=%u, bots counted as ready=%u  (count=%u state=%u +2C=%u)", nr, g_FH2ReadyForced, cnt, t28, t2c); }
    }
    {   // v1.0.72: collision notes
        static DWORD seenColl = 0;
        if (noteReset) seenColl = 0;
        DWORD nc = g_FH2CollN;
        while (seenColl < nc && seenColl < 120 && logged < 900)
        {
            DWORD* e = g_FH2CollRec[seenColl];
            ++logged;
            FH2_Log("v1.0.72 COLL #%u: %s caller=%08X car=%08X mode=%u flagword(+4)=%08X  lobby type=%u +2C=%u", seenColl + 1, (e[0] & 0xFF) == 1 ? "SetCollisionType" : "SetGhost", e[1], e[2] - 4,
                (e[0] >> 8) & 0xFF, e[3], (e[0] >> 16) & 0xFF, e[0] >> 24);
            ++seenColl;
        }
    }
    {   // v1.0.78: drivatar count notes
        static DWORD seenSet = 0;
        if (noteReset) seenSet = 0;
        DWORD nset = g_FH2AiSetN;
        while (seenSet < nset && seenSet < 12 && logged < 900)
        {
            DWORD* e = g_FH2AiSetRec[seenSet];
            ++logged;
            FH2_Log("v1.0.78 DRIVATARS #%u: lobby=%08X max-AI byte was %u -> set to %u   (server allowance %u, Drivatars %s)", seenSet + 1, e[0], e[1], e[2], e[3] & 0xFF, (e[3] & 0x100) ? "on" : "off");
            ++seenSet;
        }
    }
    {   // v1.0.78: car selection notes
        static DWORD seenCar = 0;
        if (noteReset) seenCar = 0;
        DWORD ncar = g_FH2CarN;
        while (seenCar < ncar && seenCar < 24 && logged < 900)
        {
            DWORD* e = g_FH2CarRec[seenCar];
            ++logged;
            FH2_Log("v1.0.78 CAR #%u: caller=%08X player type(+7)=%u class=%u rental-only argument=%u -> %u   lobby type=%u rental byte(+0x463)=%u",
                seenCar + 1, e[0], e[1] & 0xFF, (e[1] >> 8) & 0xFF, (e[1] >> 16) & 0xFF, e[1] >> 24, e[2] >> 8, e[2] & 0xFF);
            ++seenCar;
        }
    }
    {   // v1.0.78: teleport-state test notes
        static DWORD seenTele = 0, lastTeleCalls = 0, teleLines = 0;
        if (noteReset) { seenTele = 0; lastTeleCalls = 0; teleLines = 0; }
        DWORD nt = g_FH2TeleRecN;
        while (seenTele < nt && seenTele < 16 && logged < 900)
        {
            ++logged;
            FH2_Log("v1.0.78 TELE #%u: car=%08X controller vtable=%08X virtual fn 0x454 = %08X said YES, answered NO.  car flagword was %08X", seenTele + 1,
                g_FH2TeleRec[seenTele][0], g_FH2TeleRec[seenTele][1], g_FH2TeleRec[seenTele][2], g_FH2TeleRec[seenTele][3]);
            ++seenTele;
        }
        {   // v1.0.111: log the recorded arguments of the player-car callback
            static DWORD seenPcb = 0;
            if (noteReset) seenPcb = 0;
            DWORD npcb = g_FH2PcbN; if (npcb > 24) npcb = 24;
            if (seenPcb < npcb && logged < 900)
            {
                DWORD* e = g_FH2PcbRec[seenPcb];
                ++logged;
                FH2_Log("v1.0.111 PLAYERCB #%u: lr=%08X r3=%08X r4=%08X r5=%08X r6=%08X r7=%08X r8=%08X r9=%08X r10=%08X  player=r10-4=%08X  *r6=%08X",
                    seenPcb + 1, e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7], e[8], e[8] - 4, e[9]);
                ++seenPcb;
            }
        }
        {   // v1.0.109: write the queued movement summaries slowly (the log queue drops bursts): one line every ~150 ms
            static DWORD mLast = 0;
            if (noteReset) { mLast = 0; g_FH2MvReset = 1; }
            DWORD nowM = GetTickCount();
            if (g_FH2MvTail != g_FH2MvHead && (DWORD)(nowM - mLast) >= 150)
            {
                mLast = nowM;
                FH2MoveRec rc = g_FH2MvQ[g_FH2MvTail % FH2_MQ];
                g_FH2MvTail = g_FH2MvTail + 1;
                FH2_Log("v1.0.110 MOVE w%u car=%08X kind=%u/%u %s calls=%u span=%ums changes=%u (%u/s) longest-unchanged=%ums longest-gap=%ums  distance=%d speed=%d biggest-step=%d (units x100, per s for speed)  v1.0.112 pose-writes=%u jumps=%u (with a write just before: %u) skipped=%u exp=%u callers=%08X:%u %08X:%u %08X:%u  v1.0.113 jumps/steps by buffer level: normal=%u/%u +120ms=%u/%u +300ms=%u/%u",
                    rc.win, rc.car, rc.kind, rc.k98, rc.ai ? "AI " : "other", rc.calls, rc.span, rc.changes, rc.span ? (rc.changes * 1000 / rc.span) : 0, rc.maxUnch, rc.maxGap, rc.dist, rc.speed, rc.stepMax,
                    rc.setW, rc.jumps, rc.jumpsSet, rc.skip, rc.expOn, rc.lr[0], rc.lrn[0], rc.lr[1], rc.lrn[1], rc.lr[2], rc.lrn[2],
                    rc.jmpL[0], rc.chgL[0], rc.jmpL[1], rc.chgL[1], rc.jmpL[2], rc.chgL[2]);
                if (rc.win == 8) FH2_Log("v1.0.110 KIND car=%08X car+2DD0=%u car+3298=%u driver(car+30C0)=%08X driver-vtable=%08X its-virtual+9C=%08X", rc.car, rc.kind, rc.k98, rc.drv, rc.drvvt, rc.fn9c);
            }
        }
        {   // v1.0.114: write the queued car-state message statistics slowly (one line every ~150 ms)
            static DWORD mmLast = 0;
            if (noteReset) { mmLast = 0; g_FH2MsHead = g_FH2MsTail = 0; for (int q = 0; q < FH2_MSN; ++q) g_FH2Ms[q].net = 0; }
            DWORD nowMm = GetTickCount();
            if (g_FH2MsTail != g_FH2MsHead && (DWORD)(nowMm - mmLast) >= 150)
            {
                mmLast = nowMm;
                FH2MsgRec mr = g_FH2MsQ[g_FH2MsTail % 32];
                g_FH2MsTail = g_FH2MsTail + 1;
                FH2_Log("v1.0.114 MSG car=%08X kind=%d net=%08X messages=%u (4 s)  active(+0xC)=0 for %u  flag+0xE set for %u  no-peer=%u  msg-flag(+0x84) set=%u  not-newer=%u  ts-step avg=%u max=%u  forced=%u  state(+0x318)=%u stall(+0x32C)=%u byte(+0xD)=%u level=%u",
                    mr.car, (int)mr.kind, mr.net, mr.calls, mr.c0, mr.e0, mr.peerNull, mr.f84, mr.notNewer, mr.dtAvg, mr.dtMax, mr.forced, mr.st318, mr.c32c, mr.b0d, mr.lvl);
            }
        }
        {   // v1.0.113: write the queued sample statistics of the remote cars slowly (one line every ~150 ms)
            static DWORD sLast = 0;
            if (noteReset) { sLast = 0; g_FH2SaHead = g_FH2SaTail = 0; for (int q = 0; q < FH2_SAN; ++q) g_FH2Sa[q].net = 0; }
            DWORD nowS = GetTickCount();
            if (g_FH2SaTail != g_FH2SaHead && (DWORD)(nowS - sLast) >= 150)
            {
                sLast = nowS;
                FH2SampRec sr = g_FH2SaQ[g_FH2SaTail % 32];
                g_FH2SaTail = g_FH2SaTail + 1;
                FH2_Log("v1.0.113 SAMPLE car=%08X net=%08X samples=%u  step(ms) min=%u avg=%u max=%u  allowance(ms) min=%u max=%u  age(ms) min=%d max=%d  too-old=%u  extra=%u  peer=%08X vt=%08X  fn34=%08X fn54=%08X fn60=%08X fn50=%08X  v34=%d v54=%d v60=%d",
                    sr.car, sr.net, sr.cnt, sr.dtMin, sr.dtAvg, sr.dtMax, sr.alMin, sr.alMax, (int)sr.ageMin, (int)sr.ageMax, sr.tooOld, sr.extra, sr.peer, sr.pvt, sr.f34, sr.f54, sr.f60, sr.f50, (int)sr.v34, (int)sr.v54, (int)sr.v60);
            }
        }
        {   // v1.0.103: every ~6 s while cars are being asked, log each car's own counters (who says YES, which controller type)
            static DWORD lastCarLog = 0;
            DWORD nowC = GetTickCount();
            if (noteReset) lastCarLog = 0;
            if (g_FH2TeleCarN > 0 && (DWORD)(nowC - lastCarLog) >= 6000 && logged < 900)
            {
                lastCarLog = nowC;
                DWORD nn = g_FH2TeleCarN; if (nn > 16) nn = 16;
                for (DWORD i = 0; i < nn; ++i)
                {
                    DWORD ctl = g_FH2TeleCar[i][3], b45a0 = 0xFF;
                    if (ctl >= 0x10000 && ctl < 0x9FFFF000 && MmIsAddressValid((PVOID)(ctl + 0x45A4))) b45a0 = *(volatile BYTE*)(ctl + 0x45A0);
                    {   // v1.0.105: why does the game give this car the special "mode" value (car+0x2D80, written by 825011D0 through 82EB4420)?  read-only
                        DWORD car = g_FH2TeleCar[i][0];
                        if (car >= 0x10000 && car < 0x9FFFF000 && MmIsAddressValid((PVOID)car) && MmIsAddressValid((PVOID)(car + 0x2DD8)))
                        {
                            DWORD fl = *(volatile DWORD*)(car + 8), md = *(volatile DWORD*)(car + 0x2D80), lastr30 = *(volatile DWORD*)(car + 0x14);
                            DWORD c2dcc = *(volatile DWORD*)(car + 0x2DCC), c2dd0 = *(volatile DWORD*)(car + 0x2DD0);
                            // the same arithmetic 825011D0 uses to turn the flag word into the mode value (0x2000 included / left out)
                            DWORD with = 0, without = 0;
                            for (int pass = 0; pass < 2; ++pass)
                            {
                                DWORD f = fl, m = 0;
                                if (pass == 1) f &= ~0x2000;
                                if ((f & 0x7910) != 0 || (f & 0x8028) == 0x8028) m = 1;
                                else if (f & 0x80) m = ((f & 5) != 0) ? 1 : 0;
                                else m = ((f & 0x800F) != 0) ? 1 : 0;
                                if (pass == 0) with = m; else without = m;
                            }
                            FH2_Log("v1.0.105 TELEMODE %u/%u: car=%08X flags(car+8)=%08X teleport0x2000=%u  mode(car+0x2D80)=%u last(car+0x14)=%u  calc_with=%u calc_without0x2000=%u  car+2DCC=%08X car+2DD0=%08X  ctl+45A0=%02X",
                                i + 1, nn, car, fl, (fl >> 13) & 1, md, lastr30, with, without, c2dcc, c2dd0, b45a0);
                        }
                    }
                    ++logged;
                    FH2_Log("v1.0.103 TELECAR %u/%u: car=%08X calls=%u controller-says-YES=%u (%u%%) controller=%08X vtable=%08X ctl+45A0=%02X  car+4=%08X car+8=%08X (when first seen)", i + 1, nn,
                        g_FH2TeleCar[i][0], g_FH2TeleCar[i][1], g_FH2TeleCar[i][2], g_FH2TeleCar[i][1] ? (g_FH2TeleCar[i][2] * 100 / g_FH2TeleCar[i][1]) : 0, ctl, g_FH2TeleCar[i][4], b45a0, g_FH2TeleCar[i][5], g_FH2TeleCar[i][6]);
                }
            }
        }
        DWORD tc = g_FH2TeleCalls;
        if (tc != lastTeleCalls && teleLines < 30 && logged < 900 && (tc - lastTeleCalls) >= 600)
        { lastTeleCalls = tc; ++logged; ++teleLines; FH2_Log("v1.0.78 TELE: test calls=%u, answered NO for a bot/Pro car=%u, passed on a YES (no Pro lobby)=%u", tc, g_FH2TeleCut, g_FH2TeleHuman); }
    }
    {   // v1.0.78: v1.0.72 showed ALL cars get collision mode 1 (on) and nobody is a ghost, so the bots' collision is switched off somewhere else.
        // Read the collision flag words of the last 7 cars set up in a Pro lobby (plain memory reads, no game calls) a few times and log them,
        // to see how a bot car differs from yours.
        static DWORD snapDone = 0, lastCollN = 0, lastCollTick = 0;
        if (noteReset) { snapDone = 0; lastCollN = 0; lastCollTick = 0; }
        DWORD nc = g_FH2CollN;
        if (nc != lastCollN) { lastCollN = nc; lastCollTick = now; snapDone = 0; }
        static const DWORD at[5] = { 3000, 12000, 25000, 45000, 70000 };
        if (nc && snapDone < 5 && (DWORD)(now - lastCollTick) >= at[snapDone] && logged < 900)
        {
            ++snapDone; ++logged;
            DWORD first = (nc > 7 ? nc - 7 : 0), last = (nc < 120 ? nc : 120);
            FH2_Log("v1.0.78 CARFLAGS snapshot %u (%u s after the last car setup):", snapDone, (DWORD)(now - lastCollTick) / 1000);
            for (DWORD i = first; i < last; ++i)
            {
                DWORD car = g_FH2CollRec[i][2] - 4;
                if (car < 0x10000 || car >= 0x9FFFF000 || !MmIsAddressValid((PVOID)car) || !MmIsAddressValid((PVOID)(car + 0x3C00))) { FH2_Log("v1.0.78 CARFLAGS car=%08X not readable", car); continue; }
                volatile DWORD* w = (volatile DWORD*)car;
                FH2_Log("v1.0.78 CARFLAGS car=%08X +4..+1C: %08X %08X %08X %08X %08X %08X %08X | ghost(+3162)=%u type(+3126)=%u +3B78=%08X +3B88=%08X +3B8C=%08X +2E1C=%08X",
                    car, w[1], w[2], w[3], w[4], w[5], w[6], w[7], (DWORD)*(volatile BYTE*)(car + 0x3162), (DWORD)*(volatile BYTE*)(car + 0x3126),
                    *(volatile DWORD*)(car + 0x3B78), *(volatile DWORD*)(car + 0x3B88), *(volatile DWORD*)(car + 0x3B8C), *(volatile DWORD*)(car + 0x2E1C));
            }
        }
    }
    DWORD sig = (b1d0 << 24) ^ (b1d1 << 16) ^ (cnt << 8) ^ (t28 << 4) ^ t2c ^ (t30 << 28) ^ (host << 30) ;
    if (sig == lastSig && (DWORD)(now - lastLog) < 30000) return;
    lastSig = sig; lastLog = now;
    if (logged >= 900) return;
    ++logged;
    FH2_Log("v1.0.78 AI: maxPlayers(+1D0)=%u maxAI(+1D1)=%u count(+10C)=%u type(+28)=%u state(+2C)=%u +30=%u host=%u keep=%d", b1d0, b1d1, cnt, t28, t2c, t30, host, g_FH2AiKeep ? 1 : 0);
}

// v1.0.97: DIAGNOSTIC for the joiner that is sent back to the lobby right after the 3,2,1 (log 20:01:44: state 11 -> 7 -> 6 -> 4 in 100 ms, no loading screen).
// Every 20 ms (plain memory reads): log each change of the lobby state (+2C) -- including the 7 -> 6 write that does NOT go through the state function --
// and each change of the game's global state word (0x8342BA58 -> word0), with the lobby fields the state handlers look at.  Max 160 lines.
static VOID FH2_V97_Watch(DWORD now)
{
    static DWORD lastS = 0xFFFFFFFF, lastG = 0xFFFFFFFF, lastGP = 0; static LONG logged = 0; static DWORD seenGen = 0;
    if (seenGen != g_FH2NoteGen) { seenGen = g_FH2NoteGen; logged = 0; lastS = lastG = 0xFFFFFFFF; lastGP = 0; }
    if (logged >= 160) return;
    DWORD con = *(volatile DWORD*)0x8344DA70;
    DWORD gp = *(volatile DWORD*)0x8342BA58;
    DWORD g = 0xFFFFFFFF, st = 0xFFFFFFFF;
    if (gp >= 0x10000 && gp < 0x9FFFFF00 && MmIsAddressValid((PVOID)gp)) g = *(volatile DWORD*)gp;
    BOOL conOk = FH2_LvOk(con, 0x9B8);
    if (conOk) st = *(volatile DWORD*)(con + 0x2C);
    if (st == lastS && g == lastG && gp == lastGP) return;
    // the global state is only interesting while a lobby exists (it changes at every screen otherwise)
    if (!conOk && st == lastS) { lastG = g; lastGP = gp; return; }
    ++logged;
    if (conOk)
        FH2_Log("v1.0.97 WATCH: tick=%u lobby+2C %d -> %d  globalState %08X -> %08X (obj %08X)  +28=%u +30=%u +54=%08X bytes(+AD,+AE,+FC,+158)=%02X %02X %02X %02X count=%u host=%u",
            now, (int)lastS, (int)st, lastG, g, gp, *(volatile DWORD*)(con + 0x28), *(volatile DWORD*)(con + 0x30), *(volatile DWORD*)(con + 0x54),
            (DWORD)*(volatile BYTE*)(con + 0xAD), (DWORD)*(volatile BYTE*)(con + 0xAE), (DWORD)*(volatile BYTE*)(con + 0xFC), (DWORD)*(volatile BYTE*)(con + 0x158),
            *(volatile DWORD*)(con + 0x10C), (DWORD)*(volatile BYTE*)(con + 0x158));
    else
        FH2_Log("v1.0.97 WATCH: tick=%u lobby object gone, globalState %08X -> %08X", now, lastG, g);
    lastS = st; lastG = g; lastGP = gp;
}

// v1.0.50 build 3: the plugin's own C runtime traps (twui) when a safe-string function (sprintf_s, strcpy_s, ...) gets an invalid argument.  xbWatson showed
// six "Break" events at FH2Revival+0x3497C right after the game started on a console running with xblGhost.  Without a handler that trap is an unhandled
// exception.  Install a handler that does NOT trap: the CRT function then just returns its error code.  The handler writes a log line with the addresses on the
// stack that point into our own image so the caller can be found (the release CRT passes no function / file names).
typedef void (__cdecl *FH2_InvalidParamFn)(const wchar_t*, const wchar_t*, const wchar_t*, unsigned int, unsigned int);
extern "C" FH2_InvalidParamFn __cdecl _set_invalid_parameter_handler(FH2_InvalidParamFn);
static __declspec(naked) DWORD FH2_GetSp()
{
	__asm
	{
		mr      r3, r1
		blr
	}
}
static void __cdecl FH2_InvalidParamHandler(const wchar_t*, const wchar_t*, const wchar_t*, unsigned int, unsigned int)
{
    // build 5: only the first 6 calls are logged, each one with a walk of the stack frames (back chain at 0(r1), the saved LR of a frame is at -8 of the frame above)
    static volatile LONG count = 0, busy = 0;
    if (InterlockedIncrement(&count) > 6) return;
    if (InterlockedCompareExchange(&busy, 1, 0) != 0) return;
    DWORD sp = FH2_GetSp(), lrs[14]; int n = 0;
    __try
    {
        for (int d = 0; d < 14 && sp > 0x10000 && sp < 0xA0000000 && (sp & 3) == 0; ++d)
        {
            if (!MmIsAddressValid((PVOID)(sp - 8)) || !MmIsAddressValid((PVOID)sp)) break;
            DWORD up = *(volatile DWORD*)sp;                  // the frame above (the caller's)
            if (up <= sp || up >= 0xA0000000 || (up & 3) != 0 || !MmIsAddressValid((PVOID)(up - 8))) break;
            lrs[n++] = *(volatile DWORD*)(up - 8);            // return address into the caller
            sp = up;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) { }
    FH2_Log("v1.0.50 CRT invalid parameter #%d (not trapped) tid=%u callers: %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X", (int)count, GetCurrentThreadId(),
        n > 0 ? lrs[0] : 0, n > 1 ? lrs[1] : 0, n > 2 ? lrs[2] : 0, n > 3 ? lrs[3] : 0, n > 4 ? lrs[4] : 0, n > 5 ? lrs[5] : 0,
        n > 6 ? lrs[6] : 0, n > 7 ? lrs[7] : 0, n > 8 ? lrs[8] : 0, n > 9 ? lrs[9] : 0, n > 10 ? lrs[10] : 0, n > 11 ? lrs[11] : 0);
    InterlockedExchange(&busy, 0);
}
static VOID FH2_InstallInvalidParamHandler()
{
    _set_invalid_parameter_handler(&FH2_InvalidParamHandler);
}

// v1.0.50 (build 2): DIAGNOSTIC, log only (plain memory reads, nothing is called).  The flow manager's state 0x0D (loading screen after a destination vote) is left by
// handler 0x825CBE38 only when the game's "something is still loading / busy" checks come back clear: object *(0x83607D48) (queried by 0x82FD2018 / 0x82FD1798) and
// the object *(0x83422224) whose task list (+0x2B8 .. +0x2BC) 0x8248DFA8 and 0x825D2450 look at.  When the state stays 0x0D for 8 s, write down what those objects
// hold so the log shows what the game is waiting for.  At most 4 dumps per run.
static VOID FH2_V50_StuckDump(DWORD now)
{
    static DWORD sinceD = 0, dumpedFor = 0, seenGen = 0; static LONG dumps = 0;
    if (seenGen != g_FH2NoteGen) { seenGen = g_FH2NoteGen; sinceD = 0; dumpedFor = 0; dumps = 0; }
    if (!g_FH2LogEnabled || dumps >= 4) return;
    DWORD gp = *(volatile DWORD*)0x8342BA58;
    if (gp < 0x10000 || gp >= 0x9FFFF000 || (gp & 3) || !MmIsAddressValid((PVOID)gp)) { sinceD = 0; return; }
    if (*(volatile DWORD*)gp != 0x0D) { sinceD = 0; return; }
    if (!sinceD) sinceD = now;
    if ((DWORD)(now - sinceD) < 8000 || dumpedFor == sinceD) return;
    dumpedFor = sinceD; ++dumps;
    FH2_Log("v1.0.50 STUCKD: flow state 0x0D for %ums -- what the game is waiting for", (DWORD)(now - sinceD));
    DWORD o1 = *(volatile DWORD*)0x83607D48;
    if (o1 >= 0x10000 && o1 < 0x9FFFF000 && !(o1 & 3) && MmIsAddressValid((PVOID)o1) && MmIsAddressValid((PVOID)(o1 + 0x80)))
    {
        const volatile DWORD* w = (const volatile DWORD*)o1;
        FH2_Log("v1.0.50 STUCKD: busy-object %08X vt=%08X: %08X %08X %08X %08X %08X %08X %08X %08X | %08X %08X %08X %08X %08X %08X %08X %08X", o1, w[0],
            w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15], w[16]);
        FH2_Log("v1.0.50 STUCKD: busy-object more: %08X %08X %08X %08X %08X %08X %08X %08X | %08X %08X %08X %08X %08X %08X %08X %08X", w[17], w[18], w[19], w[20], w[21], w[22], w[23], w[24],
            w[25], w[26], w[27], w[28], w[29], w[30], w[31], w[32]);
    }
    else FH2_Log("v1.0.50 STUCKD: busy-object pointer %08X is not readable", o1);
    DWORD h = *(volatile DWORD*)0x83422224;
    if (h >= 0x10000 && h < 0x9FFFF000 && !(h & 3) && MmIsAddressValid((PVOID)h) && MmIsAddressValid((PVOID)(h + 0x2C0)))
    {
        DWORD b = *(volatile DWORD*)(h + 0x2B8), e = *(volatile DWORD*)(h + 0x2BC);
        FH2_Log("v1.0.50 STUCKD: task holder %08X list %08X .. %08X (%d items) flag(+0x20C5 of the other object) -- items follow", h, b, e, (int)((e - b) / 4));
        if (b >= 0x10000 && e >= b && (e - b) <= 64 * 4 && MmIsAddressValid((PVOID)b))
        {
            for (DWORD p = b; p < e && p < b + 12 * 4; p += 4)
            {
                DWORD it = *(volatile DWORD*)p;
                if (it >= 0x10000 && it < 0x9FFFF000 && !(it & 3) && MmIsAddressValid((PVOID)it) && MmIsAddressValid((PVOID)(it + 0x40)))
                {
                    const volatile DWORD* w = (const volatile DWORD*)it;
                    DWORD vt = w[0];
                    DWORD f7 = (vt >= 0x10000 && vt < 0x9FFFF000 && MmIsAddressValid((PVOID)(vt + 0x20))) ? *(volatile DWORD*)(vt + 0x1C) : 0;
                    FH2_Log("v1.0.50 STUCKD: item %08X vt=%08X vfunc1C=%08X: %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X", it, vt, f7,
                        w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11], w[12]);
                }
                else FH2_Log("v1.0.50 STUCKD: item pointer %08X not readable", it);
            }
        }
    }
    else FH2_Log("v1.0.50 STUCKD: task holder pointer %08X is not readable", h);
}

static VOID FH2_SoloPulse(DWORD now)
{
    if (!g_FH2SoloPulse) return;
    static DWORD stableSince = 0, pulseAt = 0, lastPulse = 0; static LONG tries = 0, logged = 0; static BOOL inPulse = FALSE;
    DWORD con = *(volatile DWORD*)0x8344DA70;
    if (!FH2_LvOk(con, 0x200)) { stableSince = 0; return; }
    volatile BYTE* host = (volatile BYTE*)(con + 0x158);
    volatile DWORD* cnt = (volatile DWORD*)(con + 0x10C);
    DWORD st = *(volatile DWORD*)(con + 0x28), st2c = *(volatile DWORD*)(con + 0x2C);
    if (inPulse)
    {
        if ((now - pulseAt) >= 100)
        {
            if (*cnt == 2) *cnt = 1;
            inPulse = FALSE;
            if (logged < 60) { ++logged; FH2_Log("v1.0.54 PULSE: count put back to %u (session state %u, +2C=%u)", *cnt, st, st2c); }
        }
        return;
    }
    DWORD st30 = *(volatile DWORD*)(con + 0x30);   // 0 in the waiting lobby, 1 once the start sequence / intermission is running
    BOOL waiting = (*host != 0 && st == 7 && st2c == 4 && st30 == 0);
    if (!waiting)
    {
        if (stableSince && logged < 60) { ++logged; FH2_Log("v1.0.54 PULSE: lobby left the waiting state (host=%u state=%u +2C=%u count=%u) after %ld tries", (DWORD)*host, st, st2c, *cnt, (long)tries); }
        stableSince = 0; if (st != 7) tries = 0;
        return;
    }
    if (*cnt != 1) { stableSince = 0; return; }
    if (!stableSince) { stableSince = now; return; }
    if ((now - stableSince) < 4000) return;
    if (tries >= 4 || (lastPulse && (now - lastPulse) < 20000)) return;
    ++tries; lastPulse = now; pulseAt = now; inPulse = TRUE;
    *cnt = 2;
    if (logged < 60) { ++logged; FH2_Log("v1.0.54 PULSE: count 1 -> 2 (try %ld, session state %u, +2C=%u)", (long)tries, st, st2c); }
}

static VOID FH2_V105_StateSample(DWORD now)
{
	if (g_FH2GridDiag) FH2_GridDiag(now);   // v1.0.36
	if (g_FH2WaitDiag || g_FH2LockDiag) FH2_WaitDiagPoll(now);   // v1.0.41/43
	// v1.0.8: also the game's connection object (global 0x8344DA70: +0x2C = connection state, 0 means "not connected to Live", +0x31 = flag)
	// and the manager's failure fields (+0x14, +0xE0, +0xE4 are written when the failure popup path runs).
	static DWORD last[8] = { 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF };
	DWORD cur[8] = { 0, 0xFFFFFFFE, 0xFFFFFFFE, 0xFFFFFFFE, 0xFFFFFFFE, 0xFFFFFFFE, 0xFFFFFFFE, 0xFFFFFFFE };
	DWORD mgr = *(volatile DWORD*)0x8344DB78;
	DWORD con = *(volatile DWORD*)0x8344DA70;
	cur[0] = mgr;
	if (mgr >= 0x10000 && mgr < 0x9FFFFF00 && MmIsAddressValid((PVOID)mgr) && MmIsAddressValid((PVOID)(mgr + 0xE8)))
	{
		cur[1] = *(volatile DWORD*)(mgr + 8);
		cur[2] = *(volatile DWORD*)(mgr + 0x14);
		cur[3] = *(volatile DWORD*)(mgr + 0xE0);
		cur[4] = *(volatile DWORD*)(mgr + 0xE4);
	}
	cur[5] = con;
	if (con >= 0x10000 && con < 0x9FFFFF00 && MmIsAddressValid((PVOID)con) && MmIsAddressValid((PVOID)(con + 0x34)))
	{
		cur[6] = *(volatile DWORD*)(con + 0x2C);
		cur[7] = *(volatile BYTE*)(con + 0x31);
	}
	BOOL changed = FALSE;
	for (int k = 0; k < 8; ++k) if (cur[k] != last[k]) changed = TRUE;
	if (changed)
	{
		FH2_Log("v1.0.8 ONLINE STATE: tick=%u mgr=%08X state=%d +14=%d +E0=%d +E4=%d | conn=%08X +2C=%d +31=%d", now, cur[0], (int)cur[1], (int)cur[2], (int)cur[3], (int)cur[4], cur[5], (int)cur[6], (int)cur[7]);
		for (int k = 0; k < 8; ++k) last[k] = cur[k];
	}
	{
		typedef DWORD (*pXamInputGetState)(DWORD, DWORD, PVOID);
		static pXamInputGetState fn = NULL; static BOOL tried = FALSE;
		static WORD lastBtn[4] = {0,0,0,0}; static DWORD lastPkt[4] = {0,0,0,0};
		if (g_FH2Pad && !tried) { tried = TRUE; fn = (pXamInputGetState)ResolveFunction("xam.xex", 401); }
		if (g_FH2Pad && fn)
			for (DWORD u = 0; u < 4; ++u)
			{
				struct { DWORD pkt; WORD btn; BYTE lt, rt; SHORT lx, ly, rx, ry; } st;
				memset(&st, 0, sizeof(st));
				if (fn(u, 0, &st) != 0) continue;
				if (st.btn != lastBtn[u])
				{
					FH2_Log("v1.0.15 PAD %u: tick=%u buttons=%04X -> %04X", u, now, lastBtn[u], st.btn);
					lastBtn[u] = st.btn;
				}
			}
	}
	{
		// v1.0.17: proof of life every 5 s, so a log that ends early can be told apart from a thread that stopped
		static DWORD lastAlive = 0;
		if (now - lastAlive >= 5000)
		{
			lastAlive = now;
			FH2_Log("v1.0.17 ALIVE: tick=%u msgCalls=%u idZero=%u lobbyChanges=%u", now, g_FH2MsgAll, g_FH2MsgN, g_FH2LobbyN);
		}
	}
	{
		static DWORD msgLogged = 0;
		DWORD mn = g_FH2MsgN;
		if (mn != msgLogged) XNotify(L"FH2: OK/cancel message");
		while (msgLogged != mn)
		{
			DWORD* e = g_FH2MsgRing[msgLogged & 15];
			FH2_Log("v1.0.13 UI MESSAGE id=0: tick=%u screen=%08X r5=%08X data=%08X caller=%08X words: %08X %08X %08X %08X %08X %08X %08X (all calls so far %u)",
				e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7], e[8], e[9], e[10], e[11], g_FH2MsgAll);
			FH2_Log("v1.0.20 UI MESSAGE dialog vtable=%08X/%08X", e[24], e[25]);
			FH2_Log("v1.0.13 UI MESSAGE stack: %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X",
				e[12], e[13], e[14], e[15], e[16], e[17], e[18], e[19], e[20], e[21], e[22], e[23]);
			++msgLogged;
			if (mn - msgLogged > 16) msgLogged = mn - 16;
		}
	}
	{
		static DWORD scrLogged = 0;
		DWORD sn = g_FH2ScrN;
		if (sn - scrLogged > 64) scrLogged = sn - 64;
		while (scrLogged != sn)
		{
			DWORD* e = g_FH2ScrRing[scrLogged & 63];
			FH2_Log("v1.0.20 SCREEN: tick=%u obj=%08X lr=%08X chain: %08X %08X %08X %08X %08X %08X %08X %08X",
				e[0], e[1], e[2], e[4], e[5], e[6], e[7], e[8], e[9], e[10], e[11]);
			if (e[2] == 0x828109F0) { g_SnapObj = e[1]; g_SnapT0 = GetTickCount(); g_SnapStage = 0; }
			if (e[2] == 0x827F58FC) { g_SnapObj2 = e[1]; g_SnapT2 = GetTickCount(); g_SnapStage2 = 0; }
			++scrLogged;
		}
	}
	{
		// v1.0.83: lobby on-show calls (see FH2_OsNote)
		static DWORD osLogged = 0;
		DWORD on = g_FH2OsRingN;
		if (on - osLogged > 16) osLogged = on - 16;
		while (osLogged != on)
		{
			DWORD* e = g_FH2OsRing[osLogged & 15];
			FH2_Log("v1.0.83 ONSHOW: tick=%u this=%08X lr=%08X vtable=%08X sinceEnter=%dms child(+200)=%08X sub(+8)=%08X fn(+4)=%08X childVt=%08X", e[0], e[1], e[2], e[3], g_FH2EnterTick ? (int)(e[0] - g_FH2EnterTick) : -1, e[4], e[5], e[6], e[7]);
			++osLogged;
		}
	}
	{
		// v1.0.84: UI events (see FH2_EvNote)
		static DWORD evLogged = 0, evLines = 0;
		DWORD en = g_FH2EvN;
		if (en - evLogged > FH2_EV_N) evLogged = en - FH2_EV_N;
		while (evLogged != en)
		{
			DWORD* e = g_FH2EvRing[evLogged % FH2_EV_N];
			if (evLines < 3000)
			{
				char s1[20], s2[20];
				for (int pass = 0; pass < 2; ++pass)
				{
					BYTE b[16]; DWORD* src = pass ? &e[12] : &e[7]; char* o = pass ? s2 : s1; int m = 0;
					for (int i = 0; i < 4; ++i) { b[i * 4] = (BYTE)(src[i] >> 24); b[i * 4 + 1] = (BYTE)(src[i] >> 16); b[i * 4 + 2] = (BYTE)(src[i] >> 8); b[i * 4 + 3] = (BYTE)src[i]; }
					int step = 1, st = 0;
					if (b[0] == 0 && b[1] >= 32 && b[1] < 127) { step = 2; st = 1; }   // wide string
					for (int i = st; i < 16 && m < 18; i += step) { if (b[i] < 32 || b[i] >= 127) break; o[m++] = (char)b[i]; }
					o[m] = 0;
				}
				FH2_Log("v1.0.84 EVENT: tick=%u sinceEnter=%dms sinceWin=%ums r3=%08X owner=%08X(vt %08X) r5=%08X name=%08X [%s] w0=%08X w1=%08X ptr0=%08X [%s] lr=%08X%s",
					e[0], g_FH2EnterTick ? (int)(e[0] - g_FH2EnterTick) : -1, e[0] - e[16], e[1], e[2], e[6], e[3], e[4], s1, e[7], e[8], e[17], s2, e[5], e[11] ? " (repeats cut)" : "");
				FH2_Log("v1.0.85 EVREAL: tick=%u name=%08X via %08X < %08X %08X %08X %08X %08X %08X %08X %08X", e[0], e[4], e[5], e[FH2_EV_U], e[FH2_EV_U + 1], e[FH2_EV_U + 2], e[FH2_EV_U + 3], e[FH2_EV_U + 4], e[FH2_EV_U + 5], e[FH2_EV_U + 6], e[FH2_EV_U + 7]);
				++evLines;
			}
			++evLogged;
		}
	}
	{
		// v1.0.88: snapshots of the event owner object (the object of the last screen id 153 request) after each "joining session" dialog, and
		// the copies taken when the on-show event fired.  (The v1.0.86 host chain dump was dropped: the objects it showed were already freed.)
		static DWORD snapFor = 0, snapStage = 0, snapLines = 0, evShown = 0, ownFor = 0;
		DWORD en2 = g_FH2EnterTick;
		if (en2 && en2 != snapFor) { snapFor = en2; snapStage = 0; ownFor = g_FH2Own153; }
		static const DWORD snapAt[6] = { 20, 120, 250, 450, 800, 1600 };
		if (snapFor && snapStage < 6 && snapLines < 1500)
		{
			DWORD age2 = GetTickCount() - snapFor;
			if (age2 >= snapAt[snapStage])
			{
				if (age2 < snapAt[snapStage] + 1500)
				{
					DWORD o[FH2_OW_W];
					FH2_OwnerCopy(g_FH2Own153 ? g_FH2Own153 : ownFor, o);
					FH2_OwnerLog("SNAP", o);
					snapLines += 9;
				}
				++snapStage;
			}
		}
		{
			DWORD on = g_FH2OwnEvN;
			if (on - evShown > 8) evShown = on - 8;
			while (evShown != on) { FH2_OwnerLog("AT-ONSHOW", g_FH2OwnEv[evShown & 7]); ++evShown; }
		}
	}
	{
		// v1.0.82: screen-by-id calls (see FH2_SidNote)
		static DWORD sidLogged = 0, sidLines = 0;
		DWORD sn2 = g_FH2SidN;
		if (sn2 - sidLogged > 64) sidLogged = sn2 - 64;
		while (sidLogged != sn2)
		{
			DWORD* e = g_FH2SidRing[sidLogged & 63];
			if (sidLines < 4000)
			{
				++sidLines;
				MEMORYSTATUS ms; ms.dwLength = sizeof(ms); GlobalMemoryStatus(&ms);
				FH2_Log("v1.0.82 SCRID: tick=%u id=%u (0x%X) ctx=%08X lr=%08X reg=%08X freePhys=%uMB chain: %08X %08X %08X %08X %08X %08X %08X",
					e[0], e[1] & 0xFFFF, e[1] & 0xFFFF, e[2], e[3], e[4], (DWORD)(ms.dwAvailPhys >> 20), e[5], e[6], e[7], e[8], e[9], e[10], e[11]);
				FH2_Log("v1.0.85 REAL: tick=%u id=%u via %08X < %08X %08X %08X %08X %08X %08X %08X %08X", e[0], e[1] & 0xFFFF, e[3], e[12], e[13], e[14], e[15], e[16], e[17], e[18], e[19]);
			}
			++sidLogged;
		}
	}
	{
		static DWORD dlgLogged = 0;
		DWORD dn = g_FH2DlgN;
		if (dn - dlgLogged > 16) dlgLogged = dn - 16;
		while (dlgLogged != dn)
		{
			DWORD* e = g_FH2DlgRing[dlgLogged & 15];
			FH2_Log("v1.0.18 DIALOG: tick=%u type=%d id=0x%X a6=%08X a7=%08X a8=%08X lr=%08X chain: %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X",
				e[0], (int)e[1], e[2], e[3], e[4], e[5], e[6], e[7], e[8], e[9], e[10], e[11], e[12], e[13], e[14], e[15], e[16], e[17], e[18], e[19]);
			if (e[2] == 0x4E) g_SnapDlg = e[3];
			// v1.0.45: the rest of the call chain (entries 14..56), 14 per line, for the speed trap 'feature unavailable' investigation
			for (int b = 20; b < 50; b += 14)
			{
				if (!e[b]) break;
				FH2_Log("v1.0.45 DIALOG id=0x%X tick=%u chain+%d: %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X",
					e[2], e[0], b - 7, e[b], e[b+1], e[b+2], e[b+3], e[b+4], e[b+5], e[b+6], e[b+7], e[b+8], e[b+9], e[b+10], e[b+11], e[b+12], e[b+13]);
			}
			++dlgLogged;
		}
	}
	{
		// v1.0.31: snapshots 0.4 s / 1.5 s / 6 s / 30 s after the loading screen appears (and 0.3 s after the in-event screen)
		static const DWORD at[4] = { 400, 1500, 6000, 30000 };
		DWORD nowS = GetTickCount();
		if (g_SnapObj && g_SnapStage < 4 && (DWORD)(nowS - g_SnapT0) >= at[g_SnapStage])
		{
			CHAR tag[48]; sprintf_s(tag, sizeof(tag), "LOAD+%ums", (unsigned)at[g_SnapStage]);
			FH2_SnapObj(tag, g_SnapObj, 0x5A0 / 4);
			if (g_SnapDlg) { sprintf_s(tag, sizeof(tag), "DLG4E+%ums", (unsigned)at[g_SnapStage]); FH2_SnapObj(tag, g_SnapDlg, 48); }
			++g_SnapStage;
		}
		if (g_SnapObj2 && g_SnapStage2 < 1 && (DWORD)(nowS - g_SnapT2) >= 300)
		{
			FH2_SnapObj("EVENT+300ms", g_SnapObj2, 0x3B8 / 4);
			++g_SnapStage2;
		}
	}
	{
		static DWORD lobbyLogged = 0;
		DWORD ln = g_FH2LobbyN;
		while (lobbyLogged != ln)
		{
			DWORD* e = g_FH2LobbyRing[lobbyLogged & 31];
			{
				MEMORYSTATUS ms2; ms2.dwLength = sizeof(ms2); GlobalMemoryStatus(&ms2);
				FH2_Log("v1.0.12 LOBBY STATE: tick=%u obj=%08X %d -> %d caller=%08X up=%08X %08X %08X freePhys=%uMB", e[0], e[1], (int)e[2], (int)e[3], e[4], e[5], e[6], e[7], (DWORD)(ms2.dwAvailPhys >> 20));
			}
			{
				DWORD* c = g_FH2LobbyCtx[lobbyLogged & 31];
				FH2_Log("v1.0.97 LOBBYCTX: tick=%u %d -> %d  globalObj=%08X globalState=%08X(0x18 = back-to-lobby)  +28=%08X +30=%08X +34=%08X +54=%08X +150=%08X +154=%08X bytes(+AD,+AE,+FC,+158)=%08X count(+10C)=%u bytes(+140,+9B4,+1D0,+1D1)=%08X +60=%08X",
					e[0], (int)e[2], (int)e[3], c[0], c[1], c[2], c[3], c[11], c[4], c[5], c[6], c[7], c[8], c[9], c[10]);
			}
			if (e[3] == 5 || e[3] == 6 || e[3] == 7 || e[3] == 9)
			{
				DWORD* pl = g_FH2LobbyPay[lobbyLogged & 31];
				FH2_Log("v1.0.100 LAUNCHINFO: %d -> %d  +B8=%08X +BC=%08X  +C0: %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X",
					(int)e[2], (int)e[3], pl[15], pl[16], pl[0], pl[1], pl[2], pl[3], pl[4], pl[5], pl[6], pl[7], pl[8], pl[9], pl[10], pl[11], pl[12], pl[13], pl[14]);
			}
			++lobbyLogged;
			if (ln - lobbyLogged > 32) lobbyLogged = ln - 32;
		}
	}
	{
		static DWORD fnLogged = 0;
		DWORD fn = g_FH2FnN;
		while (fnLogged != fn)
		{
			DWORD* e = g_FH2FnRing[fnLogged & 31];
			static const char* nm[7] = { "?", "START-LAUNCH 829E77E0 (puts the lobby in state 6)", "LAUNCH-INFO-RECEIVED 829F0EE8 (sets +AD)", "START-OR-WAIT 829EA248", "ENTER-GAME-FLOW 829D6CB8 (asks the flow manager to leave the lobby)", "FLOW-REQUEST 825D4EF8 (obj=manager, arg=request; lobby+2C col = request mode, host col = manager state, launchObj col = manager mode)", "START-MESSAGE 829FFB98 (joiner: needs lobby state 4)" };
			FH2_Log("v1.0.99 FNCALL: tick=%u %s lobby=%08X arg=%08X caller=%08X up=%08X %08X %08X  gameState=%08X lobby+2C=%d host=%d launchObj(+4)=%08X",
				e[0], nm[e[1] < 7 ? e[1] : 0], e[2], e[3], e[4], e[5], e[6], e[7], e[8], (int)e[9], (int)e[10], e[11]);
			if (e[12] != 0xFFFFFFFF)
				FH2_Log("v1.0.100 FNCALL-ARG: words at arg: %08X %08X %08X %08X %08X %08X %08X %08X", e[12], e[13], e[14], e[15], e[16], e[17], e[18], e[19]);
			++fnLogged;
			if (fn - fnLogged > 32) fnLogged = fn - 32;
		}
	}
	{
		static DWORD popupLogged = 0;
		DWORD pn = g_FH2PopupN;
		while (popupLogged != pn)
		{
			DWORD* e = g_FH2PopupRing[popupLogged & 15];
			FH2_Log("v1.0.6 POPUP: tick=%u index=%d type=%d caller=%08X", e[0], (int)e[1], (int)e[2], e[3]);
			++popupLogged;
			if (pn - popupLogged > 16) popupLogged = pn - 16;
		}
	}
}

// v1.0.33: guest log.  Until g_FH2GuestMs after a title start nothing is logged and none of the log-only hooks are installed, so a joiner's
// invite-join relaunch runs exactly like a plain 'skipfiles legacy' console.  Then, from the poll thread, logging is switched on and the
// hooks that 'log' would have installed at the title start are installed now (import-table patches are single-word writes; the five code
// hooks overwrite the first four instructions of rarely-called functions).
static VOID FH2_GuestLogStart(DWORD now)
{
    extern int g_FH2Stage;
    extern BOOL g_FH2NoDiag;
    PLDR_DATA_TABLE_ENTRY mod = (PLDR_DATA_TABLE_ENTRY)*XexExecutableModuleHandle;
    FH2_GuestNetResync();
    g_FH2LogEnabled = TRUE;
    FH2_Log("v1.0.33 GUEST LOG started %u ms after the title start (tick=%u). Everything before this point was not logged.", (unsigned)(now - g_FH2_V095_Epoch), now);
    FH2_Log("v1.0.40 GAME BUILD: TimeDateStamp=0x%08X (the host/blub build is 0x542E797E)", mod ? (unsigned)mod->TimeDateStamp : 0u);
    if (g_FH2Stage >= 3 && mod && mod->TimeDateStamp == 0x542E797E) SetupFH2V095TraceHooks();
    if (g_FH2Stage >= 3) SetupFH2PeerTraceHooks();
    if (!g_FH2NoDiag) { FH2_InstallPopupHook(); FH2_InstallLobbyHook(); FH2_InstallMsgHook(); FH2_InstallDlgHook(); FH2_InstallScrHook(); FH2_InstallSidHook(); FH2_InstallOsHook(); FH2_InstallEvHook(); FH2_InstallUiHook(); FH2_InstallShowHook(); FH2_InstallLobbyScreenHooks(); FH2_InstallRequestHooks(); }
    FH2_Log("v1.0.33 GUEST LOG: hooks installed (stage=%d nodiag=%d).", g_FH2Stage, g_FH2NoDiag ? 1 : 0);
}

static VOID FH2_V095_PollWorker()
{
    FH2V095Ctx ctx;
    BOOL wasActive = FALSE;
    memset(&ctx, 0, sizeof(ctx));

    while (bRunContinuous)
    {
        DWORD now = GetTickCount();
        DWORD title = XamGetCurrentTitleId();
        if (title == ForzaHorizon2)
            g_FH2_V095_LastFh2Tick = now;
        g_FH2PollPhase = 1; ++g_FH2PollLoops;   // v1.0.79: the heartbeat file (own thread, below) shows where this thread is
        __try { FH2_LogFlush(); } __except (EXCEPTION_EXECUTE_HANDLER) { }   // v1.0.19 (v1.0.79: a fault here must not end the thread; the heartbeat moved to its own thread)

        // v1.0.33: guest log
        if (g_FH2GuestLog && g_FH2GuestArmed && title == ForzaHorizon2 && g_FH2_V095_Epoch != 0 && (DWORD)(now - g_FH2_V095_Epoch) >= g_FH2GuestMs)
        {
            g_FH2GuestArmed = FALSE;
            __try { FH2_GuestLogStart(now); } __except (EXCEPTION_EXECUTE_HANDLER) { }
        }

        // Active while FH2 is running and for 25 s after it last was, so the relaunch gap is covered.
        BOOL active = g_FH2LogEnabled && g_FH2_V095_LastFh2Tick != 0 && (now - g_FH2_V095_LastFh2Tick) < 25000;
        if (active && !wasActive)
        {
            if (g_FH2_V095_Epoch == 0) g_FH2_V095_Epoch = now;
            ctx.haveLast = FALSE;
            ctx.haveSign = FALSE;
            FH2_V095_SAY("v0.9.5 POLL: armed (20 ms) title=0x%08X tick=%u", title, now);
        }
        wasActive = active;

        if (active)
        {
            g_FH2PollPhase = 2;
            __try { FH2_V105_StateSample(now); } __except (EXCEPTION_EXECUTE_HANDLER) { }
            g_FH2PollPhase = 3;
            __try { FH2_LobbyViewSample(now); } __except (EXCEPTION_EXECUTE_HANDLER) { }   // v1.0.51
            g_FH2PollPhase = 4;
            __try { FH2_SoloForce(now); } __except (EXCEPTION_EXECUTE_HANDLER) { }   // v1.0.53
            g_FH2PollPhase = 5;
            __try { FH2_SoloPulse(now); } __except (EXCEPTION_EXECUTE_HANDLER) { }   // v1.0.54
            g_FH2PollPhase = 6;
            __try { FH2_MeetSample(now); } __except (EXCEPTION_EXECUTE_HANDLER) { }   // v1.0.55
            g_FH2PollPhase = 7;
            __try { FH2_AiWatch(now); } __except (EXCEPTION_EXECUTE_HANDLER) { }   // v1.0.60
            // (v1.0.50 build 8: FH2_V52_Watch moved below, out of this Log-only block)
            __try { FH2_V97_Watch(now); } __except (EXCEPTION_EXECUTE_HANDLER) { }   // v1.0.97
            __try { FH2_V50_StuckDump(now); } __except (EXCEPTION_EXECUTE_HANDLER) { }   // v1.0.50 build 2
            g_FH2PollPhase = 8;
            __try { FH2_V095_PollOnce(&ctx, now); }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                static volatile LONG faults = 0;
                LONG n = InterlockedIncrement(&faults);
                if (n <= 10) FH2_Log("v0.9.5 POLL: caught fault in PollOnce (#%d)", n);
            }
        }
        // v1.0.50 build 8: the race result report (drivatars on the website) must NOT depend on Log = true.  The public ini has Log = false, so in
        // build 7 this watcher never ran and no result was ever sent.  It runs whenever the game is the running title, unless ReportResults = false.
        if (!g_FH2NoReport && title == ForzaHorizon2)
        {
            __try { FH2_V52_Watch(now); } __except (EXCEPTION_EXECUTE_HANDLER) { }
        }
        g_FH2PollPhase = 9;
        Sleep(20);
    }
    FH2_LogFlush();
    g_FH2_V095_PollDone = 1;
}

// v1.0.79: the heartbeat file (FH2P2P_HB.txt) is written by its own small thread now, so it keeps going when the poll thread hangs and then shows
// pollPhase (where the poll thread is: 1 log flush, 2..8 the samplers, 9 sleeping) and pollLoops (how often it went round).  If pollLoops stands still
// while the time keeps moving, the poll thread is stuck in that phase.
static VOID FH2_HbWorker()
{
    while (bRunContinuous)
    {
        __try { FH2_V0920_Heartbeat(GetTickCount(), XamGetCurrentTitleId()); } __except (EXCEPTION_EXECUTE_HANDLER) { }
        Sleep(250);
    }
}

// v1.0.2: after writing instructions into the game image, push them out of the data cache and invalidate the instruction cache.
static VOID FH2_FlushCode(VOID* p, DWORD bytes)
{
	BYTE* b = (BYTE*)p;
	for (DWORD o = 0; o < bytes; o += 4) __dcbst(0, (VOID*)(b + o));
	__sync();
	typedef VOID (NTAPI *pFH2_Sweep)(PVOID, DWORD);
	pFH2_Sweep sweep = (pFH2_Sweep)ResolveFunction("xboxkrnl.exe", 171);   // KeSweepIcacheRange, same as the crashlog hooks
	if (sweep) sweep((PVOID)b, bytes);
	__sync();
	__isync();
}

// v1.0.50 build 5: build the far register-save helper when the game has none.  The game WITH the title update has it at 0x832FFF40 (19 register saves, stw r12,-8(r1),
// the return-address cookie, blr).  The game WITHOUT the title update has that spot empty (all zero), and every hook stub of this plugin that replays a function's
// first instructions calls it ("bl 0x832FFF74" ...): an empty spot is an illegal instruction, so a hook that installed anyway (the car-state message hook does not
// look at that word) would crash the game the first time it ran.  The near copy at 0x82C01410 is the same saves without the cookie; copy it.  Nothing is written
// when the far helper is already there, when the near copy is not the expected one, or when the spot is not empty.  ini HelperFix = false (word nohelperfix) skips it.
extern BOOL g_FH2NoHelperFix;
static VOID FH2_FarHelperEnsure()
{
	static const DWORD expect[20] = { 0xF9C1FF68, 0xF9E1FF70, 0xFA01FF78, 0xFA21FF80, 0xFA41FF88, 0xFA61FF90, 0xFA81FF98, 0xFAA1FFA0, 0xFAC1FFA8, 0xFAE1FFB0,
		0xFB01FFB8, 0xFB21FFC0, 0xFB41FFC8, 0xFB61FFD0, 0xFB81FFD8, 0xFBA1FFE0, 0xFBC1FFE8, 0xFBE1FFF0, 0x9181FFF8, 0x4E800020 };
	DWORD* fr = (DWORD*)0x832FFF40;
	const DWORD* nr = (const DWORD*)0x82C01410;
	if (!MmIsAddressValid((PVOID)fr) || !MmIsAddressValid((PVOID)(fr + 23)) || !MmIsAddressValid((PVOID)nr) || !MmIsAddressValid((PVOID)(nr + 19)))
	{ FH2_Log("v1.0.50 helper: the helper addresses are not mapped, nothing done."); return; }
	if (fr[0] == expect[0] && fr[17] == expect[17] && fr[18] == expect[18])
	{ FH2_Log("v1.0.50 helper: far register-save helper (832FFF40) is present = the game WITH the title update."); return; }
	DWORD nz = 0; for (int i = 0; i < 23; ++i) if (fr[i] != 0) ++nz;
	if (nz != 0)
	{ FH2_Log("v1.0.50 helper: far helper spot (832FFF40) holds %u unknown words (%08X %08X %08X), nothing done.", nz, fr[0], fr[1], fr[2]); return; }
	for (int i = 0; i < 20; ++i)
		if (nr[i] != expect[i]) { FH2_Log("v1.0.50 helper: near copy (82C01410) differs at word %d (%08X), nothing done.", i, nr[i]); return; }
	FH2_Log("v1.0.50 helper: the far register-save helper (832FFF40) is EMPTY = the game WITHOUT the title update.");
	if (g_FH2NoHelperFix) { FH2_Log("v1.0.50 helper: ini HelperFix = false, the far helper is NOT built (hooks that replay it can crash the game)."); return; }
	memcpy(fr, nr, 20 * sizeof(DWORD));
	FH2_FlushCode(fr, 20 * sizeof(DWORD));
	BOOL ok = TRUE; for (int i = 0; i < 20; ++i) if (fr[i] != expect[i]) ok = FALSE;
	FH2_Log("v1.0.50 helper: far helper built from the near copy: %s (832FFF40 %08X ... 832FFF88 %08X 832FFF8C %08X).", ok ? "OK" : "READBACK DIFFERS", fr[0], fr[18], fr[19]);
}

// v1.0.79: the plugin stays loaded when the game is relaunched, but a relaunch is a NEW game process: every code patch is gone and has to be made again.
// The hook installers skip themselves when their "installed" flag is set, and those flags were never cleared, so after a relaunch none of the AI hooks
// (drivatar count, bot cars, bot collision, start gate, ...) was in the new process.  Cleared here at every title start, together with the counters
// the hooks keep and the poll thread's notes (they start from zero again for every game run).
static VOID FH2_ResetForNewTitle()
{
	g_FH2MeetHookInstalled = FALSE; g_FH2AiBlockInstalled = FALSE; g_FH2KickInstalled = FALSE; g_FH2InGameInstalled = FALSE; g_FH2TrailInstalled = FALSE;
	g_FH2ReadyInstalled = FALSE; g_FH2CollInstalled = FALSE; g_FH2TeleInstalled = FALSE; g_FH2CarInstalled = FALSE; g_FH2AiCountInstalled = FALSE;
	g_FH2AiAllow = 0; g_FH2AiLastWritten = 0xFFFFFFFF; g_FH2AiSetN = 0;
	g_FH2AiBlockN = 0; g_FH2AiBlockSkipped = 0; g_FH2KickN = 0; g_FH2KickSkipped = 0; g_FH2InGameForced = 0; g_FH2PredCalls = 0; g_FH2TrailN = 0;
	g_FH2ReadyForced = 0; g_FH2ReadyCalls = 0; g_FH2CollN = 0; g_FH2TeleCalls = 0; g_FH2TeleCut = 0; g_FH2TeleHuman = 0; g_FH2TeleRecN = 0; g_FH2TeleCarN = 0; g_FH2CarN = 0;
	++g_FH2NoteGen;
}

// Called every time the FH2 title is detected (first launch and every relaunch).
static VOID FH2_V095_OnTitleDetected()
{
    DWORD now = GetTickCount();
    g_FH2_V095_LastFh2Tick = now;
    g_FH2_V095_Epoch = now;
    if (g_FH2GuestLog) { g_FH2LogEnabled = FALSE; g_FH2GuestArmed = TRUE; }   // v1.0.33: every title start begins with logging off
    { extern BOOL g_FH2LateLog; if (g_FH2LateLog) InterlockedExchange(&g_FH2LogHold, 1); }   // v1.0.28: no file I/O from the first moment of the title start
    InterlockedExchange(&g_FH2_V095_Lines, 0);
    FH2_V095_ResetTraceCounters();
    FH2_WaitDiagReset();   // v1.0.41
    if (InterlockedCompareExchange(&g_FH2_V095_PollStarted, 1, 0) == 0)
        ThreadMe((LPTHREAD_START_ROUTINE)FH2_V095_PollWorker);
    static volatile LONG hbStarted = 0;   // v1.0.79
    if (InterlockedCompareExchange(&hbStarted, 1, 0) == 0)
        ThreadMe((LPTHREAD_START_ROUTINE)FH2_HbWorker);
}

VOID Initialise()
{
	hXam = GetModuleHandle(MODULE_XAM);

	if (MountPath(MOUNT_POINT, GetMountPath()) != 0)
	{
		Sunrise_Dbg("Failed to set mount point!");
		return;
	}

	while (bRunContinuous)
	{

		DWORD TitleID = XamGetCurrentTitleId();

		if (TitleID != LastTitleId)
		{
			LastTitleId = TitleID; // Set the last title id  to the current title id so we don't loop rechecking

			if (TitleID == ForzaHorizon2)
			{
				PLDR_DATA_TABLE_ENTRY PLDR_FH2xex = (PLDR_DATA_TABLE_ENTRY)*XexExecutableModuleHandle;
				Sunrise_Dbg("Forza Horizon 2 detected! TimeDateStamp: 0x%X", PLDR_FH2xex->TimeDateStamp);

				extern int g_FH2Stage;
				extern BOOL g_FH2SkipFiles, g_FH2SkipPopup, g_FH2SkipAvail, g_FH2NoTimeoutPatch, g_FH2NoDiag;
				FH2_ResetForNewTitle();   // v1.0.79: a relaunch is a new game process, the hooks must be installed again
				FH2_EarlyLogFlag();
				FH2_InstallInvalidParamHandler();   // v1.0.50 build 3
				FH2_Log("FH2 detected. TitleID=0x%08X TimeDateStamp=0x%08X",
					TitleID, PLDR_FH2xex->TimeDateStamp);
				{   // v1.0.50 build 4: which executable image is this?  (log only: reads and writes text, patches nothing)
					const wchar_t* wn = (const wchar_t*)PLDR_FH2xex->FullDllName.Buffer; CHAR nm[120]; int ni = 0;
					if (wn) for (; wn[ni] && ni < 119; ++ni) nm[ni] = (wn[ni] < 128) ? (CHAR)wn[ni] : '?';
					nm[ni] = 0;
					FH2_Log("v1.0.50 IMAGE: name=%s base=%08X sizeNt=%08X", nm, (DWORD)PLDR_FH2xex->ImageBase, (DWORD)PLDR_FH2xex->SizeOfNtImage);
					static const DWORD probe[] = { 0x82000000, 0x829EA3A8, 0x82887020, 0x829E31F8, 0x82FF5588, 0x825ECE68, 0x832FFF70, 0x82C01440, 0x82261CE8, 0x92261CE8 };
					for (int pi = 0; pi < 10; ++pi)
					{
						const DWORD* q = (const DWORD*)probe[pi];
						if (MmIsAddressValid((PVOID)q) && MmIsAddressValid((PVOID)(q + 5)))
							FH2_Log("v1.0.50 IMAGE: %08X: %08X %08X %08X %08X %08X %08X", probe[pi], q[0], q[1], q[2], q[3], q[4], q[5]);
						else
							FH2_Log("v1.0.50 IMAGE: %08X: not mapped", probe[pi]);
					}
				}
				FH2_FarHelperEnsure();   // v1.0.50 build 5: game without the title update: build the far save helper the hook stubs call

					if (g_FH2Stage >= 1) FH2_V095_OnTitleDetected();
					// v0.9.6: install the v0.9.5 traces FIRST (before the slower patches below) so the game's early startup calls
					// (notification listeners, sign-in, storage checks) are seen as soon as possible after a relaunch.
					if (g_FH2Stage >= 3 && g_FH2LogEnabled && PLDR_FH2xex->TimeDateStamp == 0x542E797E) SetupFH2V095TraceHooks();

				// ProjectRoadTrip's modified default.xex differs from the clean retail
				// image by only 28 bytes: it renames the protected-file table entries
				// for gamemodes.zip and zipmanifest.xml.  TU09 keeps those table
				// strings at the same virtual addresses, so reproduce that exact
				// behavior in memory rather than replacing the user's default.xex.
				if (g_FH2Stage == 0)
				{
					FH2_Log("v1.0.1 stage0: nothing installed (diagnostic).");
					XNotify(L"FH2Revival v1.0.9 stage 0");
				}
				else if (PLDR_FH2xex->TimeDateStamp == 0x542E797E)
				{
					CHAR* pGameModes = (CHAR*)0x83662D39;
					CHAR* pZipManifest = (CHAR*)0x8366D623;

					const CHAR GameModesOriginal[] = "gamemodes.zip";
					const CHAR GameModesPatched[] = "abcdefghijklm";
					const CHAR ZipManifestOriginal[] = "zipmanifest.xml";
					const CHAR ZipManifestPatched[] = "opqrstuvwxyzlhn";

					BOOL bGameModesOK = FALSE;
					BOOL bZipManifestOK = FALSE;

					if (g_FH2SkipFiles)
					{
						bGameModesOK = TRUE; bZipManifestOK = TRUE;
						FH2_Log("v1.0.2 skipfiles: protected-file renames NOT applied.");
					}
					else {
					if (memcmp(pGameModes, GameModesOriginal, sizeof(GameModesOriginal)) == 0)
					{
						memcpy(pGameModes, GameModesPatched, sizeof(GameModesPatched));
						bGameModesOK = TRUE;
						FH2_Log("Protected-file table patch: gamemodes.zip renamed at 0x83662D39.");
					}
					else if (memcmp(pGameModes, GameModesPatched, sizeof(GameModesPatched)) == 0)
					{
						bGameModesOK = TRUE;
						FH2_Log("Protected-file table patch: gamemodes.zip entry was already patched.");
					}
					else
					{
						FH2_Log("Protected-file table patch FAILED at 0x83662D39 (unexpected bytes).");
					}

					if (memcmp(pZipManifest, ZipManifestOriginal, sizeof(ZipManifestOriginal)) == 0)
					{
						memcpy(pZipManifest, ZipManifestPatched, sizeof(ZipManifestPatched));
						bZipManifestOK = TRUE;
						FH2_Log("Protected-file table patch: zipmanifest.xml renamed at 0x8366D623.");
					}
					else if (memcmp(pZipManifest, ZipManifestPatched, sizeof(ZipManifestPatched)) == 0)
					{
						bZipManifestOK = TRUE;
						FH2_Log("Protected-file table patch: zipmanifest.xml entry was already patched.");
					}
					else
					{
						FH2_Log("Protected-file table patch FAILED at 0x8366D623 (unexpected bytes).");
					}

					}
					if (bGameModesOK && bZipManifestOK)
					{
						// TU09 native Turn 10 server-down popup path.
						// 0x8284AD60 is the routine that loads IDS_Turn10ServersDown.
						// At 0x82845194 the retail instruction is:
						//     0x40820054   bne +0x54
						// When the condition is false, execution falls through into the
						// popup-building code (which loads the localized server-down text).
						// For this diagnostic build, make that branch unconditional:
						//     0x48000054   b +0x54
						// This deliberately suppresses the native server-unavailable popup
						// without changing the network stack yet.
						DWORD* pServerDownBranch = (DWORD*)0x82845194;
						const DWORD ServerDownOriginal = 0x40820054;
						const DWORD ServerDownPatched = 0x48000054;

						BOOL bServerPopupPatchOK = FALSE;
						if (g_FH2SkipPopup)
						{
							bServerPopupPatchOK = TRUE;
							FH2_Log("v1.0.2 skippopup: server-down branch NOT patched.");
						}
						else if (*pServerDownBranch == ServerDownOriginal)
						{
							*pServerDownBranch = ServerDownPatched;
							FH2_FlushCode(pServerDownBranch, 4);
							bServerPopupPatchOK = TRUE;
							FH2_Log("Native server-down popup branch patched at 0x82845194: 0x%08X -> 0x%08X.", ServerDownOriginal, ServerDownPatched);
						}
						else if (*pServerDownBranch == ServerDownPatched)
						{
							bServerPopupPatchOK = TRUE;
							FH2_Log("Native server-down popup branch was already patched at 0x82845194.");
						}
						else
						{
							FH2_Log("Native server-down popup patch FAILED at 0x82845194. Found 0x%08X, expected 0x%08X.", *pServerDownBranch, ServerDownOriginal);
						}

						if (bServerPopupPatchOK)
						{
							// v0.5.3 - Road Trip focused build.
							// Keep only the two bypasses already proven useful: the initial internal
							// availability getter and the first native server-down branch.  v0.5.2's
							// forced +0x281 branch is intentionally NOT applied because hardware testing
							// showed it causes an immediate Road Trip failure before playlist selection.
							DWORD* pAvail = (DWORD*)0x823F2870;
							const DWORD Avail0 = 0x81632334;
							const DWORD Avail1 = 0x2F0B0002;
							const DWORD ReturnTrue0 = 0x38600001; // li r3,1
							const DWORD ReturnTrue1 = 0x4E800020; // blr

							BOOL bAvailOK = FALSE;
							if (g_FH2SkipAvail)
							{
								bAvailOK = TRUE;
								FH2_Log("v1.0.2 skipavail: availability getter NOT patched.");
							}
							else if (pAvail[0] == Avail0 && pAvail[1] == Avail1)
							{
								pAvail[0] = ReturnTrue0;
								pAvail[1] = ReturnTrue1;
								FH2_FlushCode(pAvail, 8);
								bAvailOK = TRUE;
								FH2_Log("v0.8.3 availability bypass installed at 0x823F2870: return TRUE.");
							}
							else if (pAvail[0] == ReturnTrue0 && pAvail[1] == ReturnTrue1)
							{
								bAvailOK = TRUE;
								FH2_Log("v0.8.3 availability bypass already present at 0x823F2870.");
							}
							else
							{
								FH2_Log("v0.8.3 availability bypass FAILED at 0x823F2870. Found %08X %08X.", pAvail[0], pAvail[1]);
							}
                            // v1.0.4: the game gives up on an online session operation 40 s after it starts (cmplwi r11,0x9C40 at three
                            // places: 0x829EDFDC, 0x82A04CAC, 0x82A04D48).  Xbox Live now needs 20-60 s to create sessions, which is
                            // enough for Road Trip lobbies but not for the free roam invite.  Raise the limit to 65 s.
                            if (!g_FH2NoTimeoutPatch)
                            {
                                static const DWORD tmSites[3] = { 0x829EDFDC, 0x82A04CAC, 0x82A04D48 };
                                for (int ti = 0; ti < 3; ++ti)
                                {
                                    DWORD* pt = (DWORD*)tmSites[ti];
                                    if (pt[0] == 0x2B0B9C40)
                                    {
                                        pt[0] = 0x2B0BFFFF;
                                        FH2_FlushCode(pt, 4);
                                        FH2_Log("v1.0.4 session timeout 40s -> 65s patched at 0x%08X.", tmSites[ti]);
                                    }
                                    else if (pt[0] == 0x2B0BFFFF)
                                        FH2_Log("v1.0.4 session timeout already patched at 0x%08X.", tmSites[ti]);
                                    else
                                        FH2_Log("v1.0.4 session timeout patch SKIPPED at 0x%08X (found %08X).", tmSites[ti], pt[0]);
                                }
                            }
                            FH2_InstallMeetHook();   // v1.0.59: needs no Log (the other hooks here are observation only)
                            FH2_InstallJoinWait();   // v1.0.50: ForceEnter (joiner launch fix) must not need Log either (it used to be installed only with the lobby observation hooks)
                            if ((g_FH2LogEnabled || g_FH2CardShow) && !g_FH2NoDiag) { FH2_InstallPopupHook();   /* v1.0.50: CardShow needs these screen hooks even with Log = false (FH2_Log is silent then) */ FH2_InstallLobbyHook(); FH2_InstallMsgHook(); FH2_InstallDlgHook(); FH2_InstallScrHook(); FH2_InstallSidHook(); FH2_InstallOsHook(); FH2_InstallEvHook(); FH2_InstallUiHook(); FH2_InstallShowHook(); FH2_InstallLobbyScreenHooks(); FH2_InstallRequestHooks(); }
                            else if (g_FH2LogEnabled) FH2_Log("v1.0.22 nodiag: popup/lobby/message/dialog/screen observation hooks NOT installed.");
                            // v1.0.9: the session manager also has a 60 s limit on the whole create sequence (timestamp at +0x144, checked at
                            // 0x82BEF574; blt at 0x82BEF578 skips the timeout).  Free roam needs 21 s + 42 s = 64 s with Live as slow as it is now,
                            // and the log shows the game aborting exactly 60 s after the first create.  Make the branch unconditional (never time out).
                            if (!g_FH2NoTimeoutPatch)
                            {
                                DWORD* pt = (DWORD*)0x82BEF578;
                                if (pt[0] == 0x41980018)
                                {
                                    pt[0] = 0x48000018;
                                    FH2_FlushCode(pt, 4);
                                    FH2_Log("v1.0.9 session sequence 60 s limit removed at 0x82BEF578.");
                                }
                                else if (pt[0] == 0x48000018)
                                    FH2_Log("v1.0.9 session sequence limit already removed at 0x82BEF578.");
                                else
                                    FH2_Log("v1.0.9 session sequence limit patch SKIPPED at 0x82BEF578 (found %08X).", pt[0]);
                            }
                            // v1.0.19: the error in the free roam invite appears about 30 s after the 0x2D create is sent (v1.0.18 run: create
                            // sent 01:17:27, OK pressed 01:18:29 about 30 s after the error), while Live needs 41 s for that create.  The game
                            // keeps a list of pending entries (+0x14 = start time, +0xA = long-operation flag) and gives up on one at start +
                            // 30000 ms (start + 10000 ms when the flag is clear), then reports an error.  Six places compute that deadline:
                            // addi rX,rY,0x7530 (4 x 0x396B7530, 1 x 0x3BAB7530) and li r3,0x7530.  Replace each by addis/lis 1 = +65536 ms.
                            if (!g_FH2NoTimeoutPatch)
                            {
                                static const struct { DWORD addr; DWORD from; DWORD to; } t30[6] = {
                                    { 0x829F80DC, 0x396B7530, 0x3D6B0001 },   // addis r11,r11,1
                                    { 0x829F9D18, 0x396B7530, 0x3D6B0001 },
                                    { 0x829F9E08, 0x396B7530, 0x3D6B0001 },
                                    { 0x82A075E8, 0x396B7530, 0x3D6B0001 },
                                    { 0x82A07A00, 0x3BAB7530, 0x3FAB0001 },   // addis r29,r11,1
                                    { 0x829F9D50, 0x38607530, 0x3C600001 },   // lis r3,1
                                };
                                for (int ti = 0; ti < 6; ++ti)
                                {
                                    DWORD* pt = (DWORD*)t30[ti].addr;
                                    if (pt[0] == t30[ti].from)
                                    {
                                        pt[0] = t30[ti].to;
                                        FH2_FlushCode(pt, 4);
                                        FH2_Log("v1.0.19 pending-entry timeout 30 s -> 65 s patched at 0x%08X.", t30[ti].addr);
                                    }
                                    else if (pt[0] == t30[ti].to)
                                        FH2_Log("v1.0.19 pending-entry timeout already patched at 0x%08X.", t30[ti].addr);
                                    else
                                        FH2_Log("v1.0.19 pending-entry timeout patch SKIPPED at 0x%08X (found %08X).", t30[ti].addr, pt[0]);
                                }
                            }
                            // v1.0.21: FOUND.  The "Creating session" dialog is a screen object whose per-frame update (0x8283BBF8) compares the time since it
                            // was shown (tick stored at +0x190) with a hard-coded 40000.0 ms (float at 0x82011268, read only by the check 0x82790650).  Past that
                            // it switches itself to the error state (+0x18C = 3) and builds the NO NETWORK ACCESS content.  v1.0.20 log: dialog created at tick
                            // 108949, error content built at tick 149014 = 40.07 s later, i.e. 2 s BEFORE Live finishes the 0x2D create (42 s).  The constant is
                            // shared with other code, so change the check instead: use the 100000.0 float at 0x82000B94 (lis r11,-0x7e00 / lfs f0,0xB94(r11)).
                            if (!g_FH2NoTimeoutPatch)
                            {
                                DWORD* pt = (DWORD*)0x82790650;
                                if (pt[0] == 0x3D608201 && pt[1] == 0x38600000 && pt[2] == 0xC00B1268)
                                {
                                    pt[0] = 0x3D608200;
                                    pt[2] = 0xC00B0B94;
                                    FH2_FlushCode(pt, 12);
                                    FH2_Log("v1.0.21 Creating-session dialog timeout 40 s -> 100 s patched at 0x82790650 (limit float now %f).", *(volatile float*)0x82000B94);
                                }
                                else if (pt[0] == 0x3D608200 && pt[2] == 0xC00B0B94)
                                    FH2_Log("v1.0.21 dialog timeout already patched at 0x82790650.");
                                else
                                    FH2_Log("v1.0.21 dialog timeout patch SKIPPED at 0x82790650 (found %08X %08X %08X).", pt[0], pt[1], pt[2]);
                            }
                            // v1.0.47: Festival tile picture (default on; FH2Synth.txt word nofestpic switches it off).
                            {
                                extern BOOL g_FH2NoFestPic;
                                if (!g_FH2NoFestPic) FH2_FestPicPatch();
                            }
                            BOOL bProvenanceOK = FALSE;
                            BOOL bRoadTripTapOK = FALSE;
                            if (bAvailOK && g_FH2Stage >= 2)
                                bProvenanceOK = SetupFH2ProvenanceTraceHooks();
                            if (bAvailOK && g_FH2Stage >= 3)
                            {
                                BOOL bProbeOK = SetupFH2XamProbeHooks();
                                FH2_Log("v0.8.4 XAM probe installed=%d", bProbeOK);
                                if (g_FH2LogEnabled) SetupFH2PeerTraceHooks();
                                bRoadTripTapOK = FH2_SetupRoadTripProvenanceProfiler(PLDR_FH2xex);
                            }

                            FH2_Log("v0.8.3 NETWORK PROVENANCE installed: avail=%d provenance=%d tap=%d.",
                                bAvailOK, bProvenanceOK, bRoadTripTapOK);
                            if (g_FH2Stage >= 3)
                            {   // v1.0.104: the notification shows the real version (it was a fixed "v1.0.78!")
                                static WCHAR wNote[40];
                                const WCHAR* pre = L"FH2Revival v";
                                int wi = 0;
                                for (; pre[wi]; ++wi) wNote[wi] = pre[wi];
                                for (int ci = 0; SunriseVers[ci] && wi < 36; ++ci, ++wi) wNote[wi] = (WCHAR)(unsigned char)SunriseVers[ci];
                                wNote[wi++] = L'!'; wNote[wi] = 0;
                                XNotify(wNote);
                            }
                            else if (g_FH2Stage == 2) XNotify(L"FH2Revival v1.0.9 stage 2");
                            else XNotify(L"FH2Revival v1.0.9 stage 1");
						}

						else
						{
							FH2_Log("v0.3.3 protected-file bypass installed, but native server-down popup patch failed; diagnostics not installed.");
							XNotify(L"FH2Revival Patch Failed!");
						}
					}
					else
					{
						FH2_Log("v0.2 protected-file bypass NOT installed completely; leaving networking untouched.");
						XNotify(L"FH2Revival Patch Failed!");
					}
				}
				else
				{
					FH2_Log("Unsupported FH2 XEX timestamp for v0.2 patch: 0x%08X", PLDR_FH2xex->TimeDateStamp);
					XNotify(L"FH2Revival Unsupported XEX!");
				}
			}
		}
		if (TitleID == ForzaHorizon2)
		{
			// v0.9.8: the loop now runs every 50 ms so a (re)launched FH2 is detected sooner; the worker keeps its 500 ms cadence.
			static DWORD s_lastWorkerTick = 0;
			FH2_XgiPollSafe();
			DWORD nowTick = GetTickCount();
			if (nowTick - s_lastWorkerTick >= 500)
			{
				s_lastWorkerTick = nowTick;
				FH2_WorkerTickSafe();
			}
		}

		Sleep(50); // v0.9.8: was 500
	}
	bLoopHasComplete = TRUE;
}


BOOL APIENTRY DllMain(HANDLE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
	switch (ul_reason_for_call)
	{
	case DLL_PROCESS_ATTACH:
		if (IsTrayOpen())
		{
			Sunrise_Dbg("Plugin load aborted! Disc tray is open");
			HANDLE hSunrise = hModule;
			bLoopHasComplete = TRUE; // Make sure we set this so we don't get stuck in a sleep loop when we unload (DLL_PROCESS_DETACH) in a sec.
			*(WORD*)((DWORD)hSunrise + 64) = 1;
			return FALSE;
		}

		bIsDevkit = *(DWORD*)0x8E038610 & 0x8000 ? FALSE : TRUE; // Simple devkit check
		Sunrise_Dbg("v%s loaded! Running on %s kernel", SunriseVers, bIsDevkit ? "Devkit" : "Retail");
		ThreadMe((LPTHREAD_START_ROUTINE)Initialise);

		break;
	case DLL_THREAD_ATTACH:
		break;
	case DLL_THREAD_DETACH:
		break;
	case DLL_PROCESS_DETACH:
		bRunContinuous = FALSE; // Exit the continuous loop
		while (!bLoopHasComplete) // Wait for loop to complete
			Sleep(100);
		if (g_FH2_V095_PollStarted)
		{
			while (!g_FH2_V095_PollDone) // v0.9.5: wait for the poll worker too
				Sleep(50);
		}

		Sleep(500);
		Sunrise_Dbg("Unloaded!");
		break;

	}
	return TRUE;
}
