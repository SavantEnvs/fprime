// Fuzz Svc::FileUplink: uplinked file packets (START / DATA / END / CANCEL, Fw::FilePacket) arriving
// on bufferSendIn, as the router hands them over, through the file-receive state machine.
// Input layout: a sequence of [2-byte big-endian length][packet bytes, packet descriptor first];
// each packet is one bufferSendIn call.
// Received files land in a per-process sandbox, $TMPDIR/fprime_fuzz_uplink_<pid>/ (the component's
// write sandbox; TMPDIR defaults to /tmp). A START destination that begins with the fixed placeholder
// "/tmp/fprime_fuzz_uplink/" is re-pointed at that directory (the packet is re-serialized with the new
// path length), so seeds can name a file inside the sandbox; any other destination is passed as is.
// No state crosses inputs: each input gets a freshly constructed FileUplink (START receive mode, no
// open file), and the sandbox is emptied after the input.
#include <FileUplinkTesterBase.hpp>
#include <Svc/FileUplink/FileUplink.hpp>
#include <dirent.h>
#include <sys/stat.h>
#include <cstring>
#include <memory>
#include <vector>
#include "fuzz_common.hpp"

namespace Svc {
// Named FileUplinkTester: the component and its autocoded base befriend that class.
class FileUplinkTester : public FileUplinkTesterBase {
  public:
    FileUplink component;
    explicit FileUplinkTester(const std::string& dir)
        : FileUplinkTesterBase("FileUplinkTester", 64), component("FileUplink") {
        this->init();
        this->component.init(10, 0);
        this->connect_to_bufferSendIn(0, this->component.get_bufferSendIn_InputPort(0));
        this->component.set_timeCaller_OutputPort(0, this->get_from_timeCaller(0));
        this->component.set_bufferSendOut_OutputPort(0, this->get_from_bufferSendOut(0));
        this->component.set_tlmOut_OutputPort(0, this->get_from_tlmOut(0));
        this->component.set_eventOut_OutputPort(0, this->get_from_eventOut(0));
        this->component.set_LogText_OutputPort(0, this->get_from_LogText(0));
        this->connect_to_pingIn(0, this->component.get_pingIn_InputPort(0));
        this->component.set_pingOut_OutputPort(0, this->get_from_pingOut(0));
        this->component.set_fileAnnounce_OutputPort(0, this->get_from_fileAnnounce(0));
        // configure() wants an absolute directory ending in '/'; writes outside it are rejected.
        this->component.configure(dir.c_str());
    }
    // deinit() tears down the component's message queue (its storage is not freed otherwise).
    ~FileUplinkTester() { this->component.deinit(); }
    void textLogIn(FwEventIdType, const Fw::Time&, const Fw::LogSeverity, const Fw::TextLogString& text) override {
        if (getenv("FPRIME_FUZZ_VERBOSE") != nullptr) {
            fprintf(stderr, "EVR: %s\n", text.toChar());
        }
    }
    void send(U8* data, FwSizeType size) {
        Fw::Buffer buffer(data, static_cast<Fw::Buffer::SizeType>(size));
        this->invoke_to_bufferSendIn(0, buffer);
        while (this->component.m_queue.getMessagesAvailable() > 0) {
            this->component.doDispatch();
        }
        this->clearHistory();
    }
};
}  // namespace Svc

namespace {
const char kPlaceholder[] = "/tmp/fprime_fuzz_uplink/";

// $TMPDIR/fprime_fuzz_uplink_<pid>/ (absolute, trailing '/'), created once per process.
const std::string& sandboxDir() {
    static const std::string dir = [] {
        std::string d = MayhemFuzz::scratchDir() + "/fprime_fuzz_uplink_" + std::to_string(getpid());
        mkdir(d.c_str(), 0700);
        return d + "/";
    }();
    return dir;
}

// Remove everything FileUplink wrote into the sandbox during this input (it only creates files).
void emptySandbox() {
    DIR* d = opendir(sandboxDir().c_str());
    if (d == nullptr) {
        return;
    }
    while (struct dirent* e = readdir(d)) {
        if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0) {
            unlink((sandboxDir() + e->d_name).c_str());
        }
    }
    closedir(d);
}

// START layout: descriptor U16, type U8 (0 = START), sequence U32, file size U32,
// source path (U8 length + bytes), destination path (U8 length + bytes).
void repointStart(std::vector<U8>& p) {
    const size_t srcLenAt = 2 + 1 + 4 + 4;
    if (p.size() <= srcLenAt || p[2] != 0) {
        return;
    }
    const size_t dstLenAt = srcLenAt + 1 + p[srcLenAt];
    if (dstLenAt >= p.size()) {
        return;
    }
    const size_t dstLen = p[dstLenAt];
    const size_t plen = sizeof(kPlaceholder) - 1;
    if (dstLen < plen || dstLenAt + 1 + dstLen > p.size() ||
        memcmp(&p[dstLenAt + 1], kPlaceholder, plen) != 0) {
        return;
    }
    std::string dst = sandboxDir() + std::string(reinterpret_cast<const char*>(&p[dstLenAt + 1 + plen]), dstLen - plen);
    if (dst.size() > 255) {
        return;
    }
    std::vector<U8> out(p.begin(), p.begin() + dstLenAt);
    out.push_back(static_cast<U8>(dst.size()));
    out.insert(out.end(), dst.begin(), dst.end());
    out.insert(out.end(), p.begin() + dstLenAt + 1 + dstLen, p.end());
    p.swap(out);
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    {
        std::unique_ptr<Svc::FileUplinkTester> tester(new Svc::FileUplinkTester(sandboxDir()));
        size_t pos = 0;
        while (pos + 2 <= size) {
            size_t len = (static_cast<size_t>(data[pos]) << 8) | data[pos + 1];
            pos += 2;
            if (len > size - pos) {
                len = size - pos;
            }
            std::vector<U8> packet(data + pos, data + pos + len);
            repointStart(packet);
            tester->send(packet.data(), packet.size());
            pos += len;
        }
    }  // the component (and any file it still has open) is destroyed here
    emptySandbox();
    return 0;
}
