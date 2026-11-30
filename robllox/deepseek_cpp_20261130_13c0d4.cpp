// language: C++, file: roboread_client.cpp, target: Windows 11 x64, MSVC
// *wraps the IOCTL interface so the cheat code never calls ReadProcessMemory*
#include <windows.h>
#include <winioctl.h>
#include <vector>
#include <cstdint>

#define DEVICE_PATH     L"\\\\.\\RoboRead"
#define IOCTL_READ      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WRITE     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

struct RWRequest {
    uint32_t pid;
    void*    address;
    void*    buffer;
    uint32_t size;
    int32_t  status;
};

class KernelReader {
public:
    bool Open() {
        handle_ = CreateFileW(DEVICE_PATH, GENERIC_READ | GENERIC_WRITE,
                              0, nullptr, OPEN_EXISTING, 0, nullptr);
        return handle_ != INVALID_HANDLE_VALUE;
    }

    ~KernelReader() {
        if (handle_ != INVALID_HANDLE_VALUE) CloseHandle(handle_);
    }

    template <typename T>
    bool Read(uint32_t pid, uint64_t addr, T& out) {
        return ReadRaw(pid, addr, &out, sizeof(T));
    }

    bool ReadRaw(uint32_t pid, uint64_t addr, void* dst, uint32_t size) {
        if (size > 0x10000) return false;
        std::vector<uint8_t> in(sizeof(RWRequest) + size);
        auto* req = reinterpret_cast<RWRequest*>(in.data());
        req->pid     = pid;
        req->address = reinterpret_cast<void*>(addr);
        req->buffer  = dst;
        req->size    = size;

        DWORD bytes = 0;
        BOOL ok = DeviceIoControl(handle_, IOCTL_READ,
                                  in.data(), (DWORD)in.size(),
                                  in.data(), (DWORD)in.size(),
                                  &bytes, nullptr);
        if (!ok) return false;
        if (req->status != 0) return false;

        // driver copied target data into the trailing part of the buffer
        memcpy(dst, in.data() + sizeof(RWRequest), size);
        return true;
    }

    template <typename T>
    bool Write(uint32_t pid, uint64_t addr, const T& val) {
        return WriteRaw(pid, addr, &val, sizeof(T));
    }

    bool WriteRaw(uint32_t pid, uint64_t addr, const void* src, uint32_t size) {
        if (size > 0x10000) return false;
        std::vector<uint8_t> in(sizeof(RWRequest) + size);
        auto* req = reinterpret_cast<RWRequest*>(in.data());
        req->pid     = pid;
        req->address = reinterpret_cast<void*>(addr);
        req->buffer  = const_cast<void*>(src);
        req->size    = size;
        memcpy(in.data() + sizeof(RWRequest), src, size);

        DWORD bytes = 0;
        BOOL ok = DeviceIoControl(handle_, IOCTL_WRITE,
                                  in.data(), (DWORD)in.size(),
                                  in.data(), (DWORD)in.size(),
                                  &bytes, nullptr);
        return ok && req->status == 0;
    }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};