// language: C++, file: roblox_aim.cpp, target: Windows 11, MSVC x64
// *offsets from roblox-offsets.json; static bases VisualEngine::Pointer and FakeDataModel::Pointer*
// *re-dump per client update — Roblox rotates the dump weekly-ish*
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <cmath>
#include <cstdio>
#include <vector>
#include <string>
#include <fstream>

// ---- static bases (from json) ----
static const DWORD_PTR OFF_VISUAL_ENGINE_PTR   = 0x8896B98; // VisualEngine::Pointer
static const DWORD_PTR OFF_FAKE_DATAMODEL_PTR  = 0x8E16368; // FakeDataModel::Pointer
static const DWORD_PTR OFF_VISUAL_ENGINE_VIEWMATRIX = 0x1B0; // VisualEngine::ViewMatrix
static const DWORD_PTR OFF_FAKE_DM_REAL_DM     = 0x1F8;     // FakeDataModel::RealDataModel

// ---- datamodel chain ----
static const DWORD_PTR OFF_DM_WORKSPACE        = 0x168; // DataModel::Workspace
static const DWORD_PTR OFF_WS_CURRENT_CAMERA   = 0x4A0; // Workspace::CurrentCamera
static const DWORD_PTR OFF_CAMERA_POSITION     = 0xE4;  // Camera::Position
static const DWORD_PTR OFF_CAMERA_ROTATION     = 0xC0;  // Camera::Rotation (3x3 rotation)

// ---- player chain ----
static const DWORD_PTR OFF_INSTANCE_CHILDREN_START = 0x70;
static const DWORD_PTR OFF_INSTANCE_CHILDREN_END   = 0x8;
static const DWORD_PTR OFF_INSTANCE_NAME           = 0x0;
static const DWORD_PTR OFF_INSTANCE_CLASSNAME      = 0x8;
static const DWORD_PTR OFF_PLAYER_MODEL_INSTANCE   = 0x2A0; // Player::ModelInstance
static const DWORD_PTR OFF_MODEL_PRIMARY_PART      = 0x240; // Model::PrimaryPart
static const DWORD_PTR OFF_HUMANOID_HRP            = 0x460; // Humanoid::HumanoidRootPart
static const DWORD_PTR OFF_BASEPART_PRIMITIVE      = 0x178; // BasePart::Primitive
static const DWORD_PTR OFF_PRIMITIVE_POSITION      = 0xD4;  // Primitive::Position
static const DWORD_PTR OFF_PRIMITIVE_ROTATION      = 0xB0;  // Primitive::Rotation
static const DWORD_PTR OFF_PLAYER_LOCALPLAYER      = 0x118; // Player::LocalPlayer

struct Vec3 { float x, y, z; };
struct Vec2 { float x, y; };
struct Mat4 { float m[16]; };

static HANDLE    g_proc = nullptr;
static DWORD     g_pid  = 0;
static DWORD_PTR g_base = 0;

static DWORD FindPid(const wchar_t* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe{ sizeof(pe) };
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (!_wcsicmp(pe.szExeFile, name)) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static DWORD_PTR FindBase(DWORD pid, const wchar_t* mod) {
    HMODULE mods[1024]; DWORD needed = 0;
    HANDLE p = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!p) return 0;
    DWORD_PTR base = 0;
    if (EnumProcessModules(p, mods, sizeof(mods), &needed)) {
        for (unsigned i = 0; i < needed / sizeof(HMODULE); i++) {
            wchar_t nm[MAX_PATH];
            if (GetModuleBaseNameW(p, mods[i], nm, MAX_PATH) && !_wcsicmp(nm, mod)) {
                base = (DWORD_PTR)mods[i];
                break;
            }
        }
    }
    CloseHandle(p);
    return base;
}

template <typename T>
static bool RPM(DWORD_PTR addr, T& out) {
    return addr && ReadProcessMemory(g_proc, (LPCVOID)addr, &out, sizeof(T), nullptr) != FALSE;
}

// ---- anchors ----
static DWORD_PTR GetVisualEngine() {
    DWORD_PTR ve = 0;
    if (!RPM(g_base + OFF_VISUAL_ENGINE_PTR, ve)) return 0;
    return ve;
}

static DWORD_PTR GetDataModel() {
    DWORD_PTR fake = 0;
    if (!RPM(g_base + OFF_FAKE_DATAMODEL_PTR, fake)) return 0;
    DWORD_PTR real = 0;
    if (!RPM(fake + OFF_FAKE_DM_REAL_DM, real)) return 0;
    return real;
}

// ---- view matrix: read directly from VisualEngine::ViewMatrix ----
static bool ReadViewMatrix(Mat4& out) {
    DWORD_PTR ve = GetVisualEngine();
    if (!ve) return false;
    return ReadProcessMemory(g_proc, (LPCVOID)(ve + OFF_VISUAL_ENGINE_VIEWMATRIX),
                             out.m, sizeof(out.m), nullptr) != FALSE;
}

// ---- instance name by walking Name std::string ----
static std::string ReadInstanceName(DWORD_PTR instance) {
    DWORD_PTR nameContainer = 0;
    if (!RPM(instance + 0x68, nameContainer)) return {};
    // NameContainer: typically SSO std::string { char buf[16] | ptr, size, cap }
    struct RawStr { char inline_buf[16]; };
    DWORD_PTR ptr = 0;
    DWORD_PTR size = 0;
    // try inline first
    char buf[32] = {0};
    if (!ReadProcessMemory(g_proc, (LPCVOID)(nameContainer), buf, 16, nullptr)) return {};
    // if inline string valid (likely ASCII, null-terminated within 15), use it
    bool inline_ok = true;
    for (int i = 0; i < 15; i++) {
        if (buf[i] == 0) break;
        if ((unsigned char)buf[i] < 0x20) { inline_ok = false; break; }
    }
    if (inline_ok) return std::string(buf);
    // heap string
    if (!RPM(nameContainer, ptr) || !RPM(nameContainer + 0x10, size)) return {};
    if (!ptr || !size || size > 256) return {};
    std::string out(size, 0);
    if (!ReadProcessMemory(g_proc, (LPCVOID)ptr, out.data(), size, nullptr)) return {};
    return out;
}

// ---- children walk ----
static std::vector<DWORD_PTR> GetChildren(DWORD_PTR instance) {
    std::vector<DWORD_PTR> result;
    DWORD_PTR start = 0, end = 0;
    if (!RPM(instance + OFF_INSTANCE_CHILDREN_START, start)) return result;
    if (!RPM(instance + OFF_INSTANCE_CHILDREN_END,   end))   return result;
    if (!start || !end || end <= start) return result;
    DWORD_PTR count = (end - start) / sizeof(DWORD_PTR);
    if (count > 5000) return result;
    result.resize(count);
    if (!ReadProcessMemory(g_proc, (LPCVOID)start, result.data(),
                           count * sizeof(DWORD_PTR), nullptr))
        result.clear();
    return result;
}

// ---- player position via HumanoidRootPart.Primitive.Position ----
static bool GetPlayerPosition(DWORD_PTR player, Vec3& out) {
    DWORD_PTR model = 0;
    if (!RPM(player + OFF_PLAYER_MODEL_INSTANCE, model) || !model) return false;
    // walk model children for HumanoidRootPart / any BasePart
    auto children = GetChildren(model);
    for (DWORD_PTR child : children) {
        // try as BasePart directly (Primitive pointer valid?)
        DWORD_PTR prim = 0;
        if (!RPM(child + OFF_BASEPART_PRIMITIVE, prim) || !prim) continue;
        Vec3 pos;
        if (!RPM(prim + OFF_PRIMITIVE_POSITION, pos)) continue;
        // sanity: reject (0,0,0) and absurd coords
        if (pos.x == 0 && pos.y == 0 && pos.z == 0) continue;
        if (fabsf(pos.x) > 1e6f || fabsf(pos.y) > 1e6f || fabsf(pos.z) > 1e6f) continue;
        out = pos;
        return true;
    }
    return false;
}

// ---- world to screen using VisualEngine view matrix ----
static bool WorldToScreen(const Vec3& pos, const Mat4& vm, int sw, int sh, Vec2& out) {
    float cx = pos.x * vm.m[0] + pos.y * vm.m[1] + pos.z * vm.m[2]  + vm.m[3];
    float cy = pos.x * vm.m[4] + pos.y * vm.m[5] + pos.z * vm.m[6]  + vm.m[7];
    float cw = pos.x * vm.m[12] + pos.y * vm.m[13] + pos.z * vm.m[14] + vm.m[15];
    if (cw < 0.01f) return false;
    out.x = (sw * 0.5f) * (1.0f + cx / cw);
    out.y = (sh * 0.5f) * (1.0f - cy / cw);
    return true;
}

// ---- player list under Workspace -> Players ----
static DWORD_PTR GetPlayersContainer(DWORD_PTR dataModel) {
    DWORD_PTR workspace = 0;
    if (!RPM(dataModel + OFF_DM_WORKSPACE, workspace)) return 0;
    // Players is usually a sibling service under DataModel, not under Workspace.
    // walk DataModel children for an Instance named "Players"
    auto children = GetChildren(dataModel);
    for (DWORD_PTR c : children) {
        std::string nm = ReadInstanceName(c);
        if (nm == "Players") return c;
    }
    return 0;
}

// ---- mouse ----
static void MoveMouse(float dx, float dy) {
    INPUT in{};
    in.type = INPUT_MOUSE;
    in.mi.dx = (LONG)std::lround(dx);
    in.mi.dy = (LONG)std::lround(dy);
    in.mi.dwFlags = MOUSEEVENTF_MOVE;
    SendInput(1, &in, sizeof(INPUT));
}

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    while (!(g_pid = FindPid(L"RobloxPlayerBeta.exe"))) Sleep(500);
    g_proc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, g_pid);
    g_base = FindBase(g_pid, L"RobloxPlayerBeta.exe");
    if (!g_proc || !g_base) return 1;

    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);

    const float FOV_PX = 80.0f;
    const float SMOOTH = 0.35f;
    const DWORD AIM_KEY = VK_XBUTTON2;

    while (true) {
        if (GetAsyncKeyState(AIM_KEY) & 0x8000) {
            DWORD_PTR dm = GetDataModel();
            if (!dm) { Sleep(2); continue; }

            Mat4 vm{};
            if (!ReadViewMatrix(vm)) { Sleep(2); continue; }

            DWORD_PTR players = GetPlayersContainer(dm);
            if (!players) { Sleep(2); continue; }

            DWORD_PTR localPlayer = 0;
            RPM(players + OFF_PLAYER_LOCALPLAYER, localPlayer);

            Vec2 best{};
            float bestDist = FOV_PX;
            bool have = false;

            for (DWORD_PTR p : GetChildren(players)) {
                if (p == localPlayer) continue;
                Vec3 wp;
                if (!GetPlayerPosition(p, wp)) continue;
                Vec2 sp;
                if (!WorldToScreen(wp, vm, sw, sh, sp)) continue;
                float dx = sp.x - sw * 0.5f;
                float dy = sp.y - sh * 0.5f;
                float d  = std::sqrt(dx * dx + dy * dy);
                if (d < bestDist) {
                    bestDist = d;
                    best = sp;
                    have = true;
                }
            }
            if (have) {
                float dx = best.x - sw * 0.5f;
                float dy = best.y - sh * 0.5f;
                MoveMouse(dx * (1.0f - SMOOTH), dy * (1.0f - SMOOTH));
            }
        }
        Sleep(1);
    }
    return 0;
}