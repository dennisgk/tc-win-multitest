#include "cli.h"
#include "tcwt_reader.h"
#include "win_debugger.h"
#include <iostream>

int wmain(int argc, wchar_t** argv) {
    CliOptions opt;
    std::wstring err;
    if (!parse_cli(argc, argv, opt, err)) {
        std::wcerr << err << L"\n";
        print_usage();
        return 2;
    }
    switch (opt.command) {
    case Command::Trace:
        return run_trace(opt.trace);
    case Command::Inspect:
        return inspect_trace(opt.inspect.in, opt.inspect.limit, opt.inspect.syscalls, opt.inspect.json, opt.inspect.verbose,
                             opt.inspect.replayReadiness, opt.inspect.objects, opt.inspect.paths, opt.inspect.handles,
                             opt.inspect.gaps, opt.inspect.blobs, opt.inspect.thread);
    case Command::Validate: {
        auto r = validate_trace(opt.validate.in);
        if (r.valid) {
            std::cout << "valid records=" << r.count << "\n";
            return 0;
        }
        std::cout << "invalid records=" << r.count << " first_error_offset=" << r.first_error_offset << " error=" << r.error << "\n";
        return 1;
    }
    case Command::Help:
    default:
        print_usage();
        return 0;
    }
}
