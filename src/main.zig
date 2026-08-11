const std = @import("std");
const args = @import("args");
const descrypt = @import("descrypt");

const Error = error{ WrongArgsNum, WrongKey, WrongIv, WrongHex, WrongInputFile, WrongOutputFile, WrongArg, FileWritingError };

const Options = struct {
    decrypt: bool = false,
    key: []const u8 = undefined,
    iv: []const u8 = undefined,
    help: bool = false,

    pub const shorthands = .{
        .d = "decrypt",
        .k = "key",
        .i = "iv",
        .h = "help",
    };
};

fn printHelp() void {
    std.log.info("[usage] descrypt [-d] -k <key:[8B/16B]> <input_file_path> <output_file_path>\n" ++
        "   -d    : decrypt(default encrypt)\n" ++
        "   -i    : iv (for CBC mode)\n" ++
        "  --help : print this message", .{});
}

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;

    const options = args.parseForCurrentProcess(Options, init, .print) catch return 1;
    defer options.deinit();

    if (options.options.help) {
        printHelp();
        return 0;
    }

    if (options.options.key.len != 16) return Error.WrongKey;
    if (options.options.iv.len != 16) return Error.WrongIv;

    const key: u64 = try parseHex(options.options.key);
    const iv: u64 = try parseHex(options.options.iv);
    const action: descrypt.Cipher.Action = if (options.options.decrypt) .decrypt else .encrypt;

    const src_filepath = options.positionals[0];
    const dst_filepath = options.positionals[1];

    const src = try std.Io.Dir.cwd().readFileAlloc(io, src_filepath, gpa, .limited(4096));
    defer gpa.free(src);

    const dst = try gpa.alloc(u8, src.len);
    defer gpa.free(dst);

    const cipher = try descrypt.Cipher.init(.{
        .key = key,
        .mode = .CBC,
        .iv = iv,
    });

    switch (action) {
        .decrypt => try cipher.perform(.decrypt, dst, src),
        .encrypt => try cipher.perform(.encrypt, dst, src),
    }

    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = dst_filepath, .data = dst });

    return 0;
}

fn parseHex(str: []const u8) !u64 {
    var i: u6 = 0;
    var out: u64 = 0;

    while (i < 16) : (i += 1) {
        const char = str[@as(u6, i)];
        var offset: u8 = 0;
        if (char >= '0' and char <= '9') {
            offset = '0';
        } else if (char >= 'A' and char <= 'F') {
            offset = 'A' - 10;
        } else if (char >= 'a' and char <= 'f') {
            offset = 'a' - 10;
        } else {
            printHelp();
            return error.WrongHex;
        }

        out |= (@as(u64, @as(u4, @truncate(char - offset))) << ((15 - i) * 4));
    }
    return out;
}
