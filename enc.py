import re

# -------- RC4 IMPLEMENTATION --------
def rc4(key, data):
    S = list(range(256))
    j = 0
    out = []

    # KSA (Key Scheduling Algorithm)
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]

    # PRGA (Pseudo Random Generation Algorithm)
    i = j = 0
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        K = S[(S[i] + S[j]) % 256]
        out.append(byte ^ K)

    return bytes(out)


# -------- READ SHELLCODE FILE --------
def extract_shellcode(file_path):
    with open(file_path, "r") as f:
        content = f.read()

    # Extract all \xNN patterns
    hex_bytes = re.findall(r'\\x([0-9a-fA-F]{2})', content)
    return bytes(int(b, 16) for b in hex_bytes)


# -------- FORMAT OUTPUT LIKE ORIGINAL --------
def format_shellcode(data, var_name="buf", line_len=16):
    output = f"unsigned char {var_name}[] = \n"

    for i in range(0, len(data), line_len):
        chunk = data[i:i+line_len]
        line = ''.join(f"\\x{b:02x}" for b in chunk)
        output += f"\"{line}\"\n"

    output += ";"
    return output


# -------- MAIN --------
if __name__ == "__main__":
    input_file = "shellcode"   # your input file
    key = b"mysecretkey"       # change this key

    shellcode = extract_shellcode(input_file)
    encrypted = rc4(key, shellcode)

    formatted = format_shellcode(encrypted)

    print(formatted)

    # Optional: save to file
    with open("encrypted_shellcode.c", "w") as f:
        f.write(formatted)
