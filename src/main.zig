const std = @import("std");
const args = @import("args");
const cryptdes = @import("cryptdes");

const Error = error{ WrongArgsNum, WrongKey, WrongIv, WrongHex, WrongInputFile, WrongOutputFile, WrongArg, FileWritingError };

const Options = struct {
    decrypt: bool = false,
    encrypt: bool = false,
    mode: cryptdes.Mode = .CBC,
    key: []const u8 = undefined,
    iv: []const u8 = undefined,
    help: bool = false,

    pub const shorthands = .{
        .d = "decrypt",
        .e = "encrypt",
        .m = "mode",
        .k = "key",
        .i = "iv",
        .h = "help",
    };
};

fn printHelp(exe_name: [:0]const u8) void {
    std.debug.print(
        \\Usage: {s} [OPTIONS]... [IN_FILE] [OUT_FILE]
        \\encrypts/decrypts files using DES cipher.
        \\
        \\Operation mode:
        \\  -d, --decrypt      decrypt file (default)
        \\  -e, --encrypt      encrypt file
        \\  -m, --mode MODE    sets block cipher mode;
        \\                     available modes: CBC (default)
        \\
        \\Parameters:
        \\  -k, --key VALUE    the key (in hexadecimal) to be used;
        \\                     must be 16 characters long
        \\  -i, --iv VALUE     the initialization vector (IV) to be used for CBC mode;
        \\                     must be 16 characters long
        \\
        \\Command info:
        \\  -h, --help         prints this help message and exit
        \\
    , .{exe_name});
}

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;

    const options = args.parseForCurrentProcess(Options, init, .print) catch return 1;
    defer options.deinit();

    if (options.options.help) {
        printHelp(options.executable_name.?);
        return 0;
    }

    if (options.options.key.len != 16) {
        std.log.err("key must be 16 characters long", .{});
        return 1;
    }
    if (options.options.iv.len != 16) {
        std.log.err("IV must be 16 characters long", .{});
        return 1;
    }

    const key = parseHex(options.options.key) catch {
        std.log.err("wrong hexadecimal character on key", .{});
        return 1;
    };
    const iv = parseHex(options.options.iv) catch {
        std.log.err("wrong hexadecimal character on IV", .{});
        return 1;
    };

    if (options.options.decrypt and options.options.encrypt) {
        std.log.err("only one mode (encrypt or decrypt) must be specified", .{});
        return 1;
    }
    const action: cryptdes.Cipher.Action = if (options.options.encrypt) .encrypt else .decrypt;

    const src_filepath = options.positionals[0];
    const dst_filepath = options.positionals[1];

    const src = try std.Io.Dir.cwd().readFileAlloc(io, src_filepath, gpa, .limited(4096));
    defer gpa.free(src);

    const dst = try gpa.alloc(u8, src.len);
    defer gpa.free(dst);

    const cipher = cryptdes.Cipher.init(.{
        .key = key,
        .mode = options.options.mode,
        .iv = iv,
    });

    switch (action) {
        inline else => |a| cipher.perform(a, dst, src) catch |err| switch (err) {
            error.InvalidSrcLenght => {
                std.log.err("the input file must be 8 bytes multiple sized", .{});
                return 1;
            },
            else => return err,
        },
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
            return error.WrongHex;
        }

        out |= (@as(u64, @as(u4, @truncate(char - offset))) << ((15 - i) * 4));
    }
    return out;
}
