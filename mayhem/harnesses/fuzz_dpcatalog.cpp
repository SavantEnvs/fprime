// Fuzz Svc::DpCatalog: BUILD_CATALOG over data product files (.fdp: the Fw::DpContainer header that
// processFile() deserializes and validates) and the catalog's transmit-state file, then
// START_XMIT_CATALOG, which walks the catalog in priority order, re-reads each product's header,
// sends it on fileOut and records the transmit state back to the state file.
// Input layout: byte 0 = flags (bit 0: a state file exists, taken from the first chunk), then a
// sequence of [2-byte big-endian length][bytes]; each further chunk is written as one product,
// Dp_<id>_<sec>_<sub>.fdp, alternately into the two catalog directories.
// Files live in a per-process scratch directory, $TMPDIR/fprime_fuzz_dpcat_<pid>/{dir0,dir1,state.dat},
// emptied after each input. fileOut accepts every send (with a distinct context, as FileDownlink
// does) and the harness completes it on fileDone. A fresh component per input, torn down with
// shutdown() (catalog memory) and deinit() (message queue).
#include <DpCatalogTesterBase.hpp>
#include <Fw/Types/MallocAllocator.hpp>
#include <Svc/DpCatalog/DpCatalog.hpp>
#include <dirent.h>
#include <sys/stat.h>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include "fuzz_chunks.hpp"
#include "fuzz_common.hpp"

namespace {
const std::string& scratchRoot() {
    static const std::string dir = [] {
        std::string d = MayhemFuzz::scratchDir() + "/fprime_fuzz_dpcat_" + std::to_string(getpid());
        mkdir(d.c_str(), 0700);
        mkdir((d + "/dir0").c_str(), 0700);
        mkdir((d + "/dir1").c_str(), 0700);
        return d;
    }();
    return dir;
}

void emptyDir(const std::string& dir) {
    DIR* d = opendir(dir.c_str());
    if (d == nullptr) {
        return;
    }
    while (struct dirent* e = readdir(d)) {
        if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0) {
            unlink((dir + "/" + e->d_name).c_str());
        }
    }
    closedir(d);
}

// Remove everything this input (and the component) wrote; the two catalog directories stay.
void emptyScratch() {
    emptyDir(scratchRoot() + "/dir0");
    emptyDir(scratchRoot() + "/dir1");
    unlink((scratchRoot() + "/state.dat").c_str());
}
}  // namespace

namespace Svc {
// Named DpCatalogTester: the component and its autocoded base befriend that class.
class DpCatalogTester : public DpCatalogTesterBase {
  public:
    Fw::MallocAllocator allocator;
    DpCatalog component;
    U32 nextContext = 1;
    U32 pendingContext = 0;
    bool pending = false;
    DpCatalogTester() : DpCatalogTesterBase("DpCatalogTester", 8), component("DpCatalog") {
        this->init();
        this->component.init(16, 0);
        this->connect_to_CmdDisp(0, this->component.get_CmdDisp_InputPort(0));
        this->connect_to_fileDone(0, this->component.get_fileDone_InputPort(0));
        this->component.set_CmdStatus_OutputPort(0, this->get_from_CmdStatus(0));
        this->component.set_fileOut_OutputPort(0, this->get_from_fileOut(0));
        // Log/LogText/Tlm stay unconnected: nothing is recorded (fixed-size tester histories).
        Fw::FileNameString dirs[2];
        dirs[0] = (scratchRoot() + "/dir0").c_str();
        dirs[1] = (scratchRoot() + "/dir1").c_str();
        Fw::FileNameString stateFile((scratchRoot() + "/state.dat").c_str());
        this->component.configure(Fw::ExternalArray<Fw::FileNameString>(dirs, FW_NUM_ARRAY_ELEMENTS(dirs)),
                                  stateFile, 100, this->allocator);
    }
    ~DpCatalogTester() {
        this->component.shutdown();
        // deinit() tears down the component's message queue (its storage is not freed otherwise).
        this->component.deinit();
    }
    Svc::SendFileResponse from_fileOut_handler(FwIndexType, const Fw::StringBase&, const Fw::StringBase&, U32, U32) override {
        this->pendingContext = this->nextContext++;
        this->pending = true;
        return Svc::SendFileResponse(Svc::SendFileStatus::STATUS_OK, this->pendingContext);
    }
    void drain() {
        while (this->component.m_queue.getMessagesAvailable() > 0) {
            this->component.doDispatch();
        }
        this->clearHistory();
    }
    void run() {
        this->sendCmd_BUILD_CATALOG(0, 1);
        this->drain();
        this->sendCmd_START_XMIT_CATALOG(0, 2, Fw::Wait::NO_WAIT, false);
        this->drain();
        // Complete each send the catalog makes (at most one per product, DP_MAX_FILES of them).
        for (int i = 0; i <= DP_MAX_FILES && this->pending; i++) {
            this->pending = false;
            this->invoke_to_fileDone(0, Svc::SendFileResponse(Svc::SendFileStatus::STATUS_OK, this->pendingContext));
            this->drain();
        }
    }
};
}  // namespace Svc

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1) {
        return 0;
    }
    const bool withState = (data[0] & 1) != 0;
    size_t index = 0;
    MayhemFuzz::forEachChunk(data + 1, size - 1, [&](std::vector<U8>& c) {
        std::string path;
        if (withState && index == 0) {
            path = scratchRoot() + "/state.dat";
        } else {
            char name[64];
            snprintf(name, sizeof name, "/dir%zu/Dp_%08zu_%08u_%08u.fdp", index % 2, index, 1000u + static_cast<unsigned>(index), 0u);
            path = scratchRoot() + name;
        }
        MayhemFuzz::writeFile(path, c.data(), c.size());
        index++;
    });
    {
        std::unique_ptr<Svc::DpCatalogTester> tester(new Svc::DpCatalogTester());
        tester->run();
    }
    emptyScratch();
    return 0;
}
