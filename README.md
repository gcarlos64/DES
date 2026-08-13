# CryptDES
This is a zig library and CLI tool to encrypt and decrypt using DES cipher.

## Library
### Usage
To use the library in your project, you must:
1. Add the dependency into your `build.zig.zon`:
```sh
zig fetch --save=cryptdes git+https://github.com/gcarlos64/cryptdes#main
````
2. Add it in your exe in `build.zig`:
```zig
exe.root_module.addImport("cryptdes", b.dependency("cryptdes", .{ .target = target, .optimize = optimize }).module("cryptdes"));
```
3. Import it in your code
```zig
const cryptdes = @import("cryptdes");
```
#### Example
```zig
const key: u64 = 0x133457799BBCDFF1;
const iv: u64 = 0x0101010101010101;

const cipher = cryptdes.Cipher.init(.{
    .key = key,
    .mode = .CBC,
    .iv = iv,
}) catch unreachable;

const plaintext: [16]u8 = .{ 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef } ** 2;
var ciphertext: [16]u8 = undefined;

try cipher.perform(.encrypt, &ciphertext, &plaintext);
```
### Zig version
By now, the branch `main` tracks Zig `0.16.0`.

## CLI tool

### Build
To build the cli tool, you need [zig](https://ziglang.org/download/). Then, you can run:
```sh
zig build
```
and it will output the binary file into `zig-out/bin/` directory.

### Usage
```
Usage: cryptdes [OPTIONS]... [IN_FILE] [OUT_FILE]
encrypts/decrypts files using DES cipher.

Operation mode:
  -d, --decrypt      decrypt file (default)
  -e, --encrypt      encrypt file
  -m, --mode MODE    sets block cipher mode;
                     available modes: CBC (default)

Parameters:
  -k, --key VALUE    the key (in hexadecimal) to be used;
                     must be 16 characters long
  -i, --iv VALUE     the initialization vector (IV) to be used for CBC mode;
                     must be 16 characters long

Command info:
  -h, --help         prints this help message and exit
```
#### Examples
- Decrypt file named file.enc into file.txt using CBC mode:
```sh
cryptdes -m CBC -k 0123456789abcdef -i fedcba9876543210  file.enc file.txt
```
- Encrypt file named file.txt into file.enc using CBC mode:
```sh
cryptdes -d -m CBC -k 0123456789abcdef -i fedcba9876543210 file.txt file.enc
```
