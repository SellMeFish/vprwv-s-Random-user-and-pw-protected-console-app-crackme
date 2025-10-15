# Crackme Writeup: vprwv's Random User and Password Protected Console App

## Overview
- **Author:** vprwv
- **Platform:** Windows x64
- **Difficulty:** 1.5/10
- **Language:** C/C++
- **Challenge:** Bypass both username and password checks

## Initial Analysis

### File Information
- **File:** ezcrackme.exe
- **Size:** 121,344 bytes
- **MD5:** efc58de797ccafe1b7709ca2f115a58a
- **SHA256:** b4d8739f662e8f9ff597f115dde9bb947e86496afdbbee699fe97d612b286b15
- **Architecture:** x86-64 PE executable

### First Run
When executed, the program prompts for username and password:
```
Enter your name: test
User not recognized.
```

This indicates the program generates random credentials at runtime and validates user input against them.

## Static Analysis with IDA Pro

### String Analysis
I began by searching for relevant strings in the binary:

**Key Strings Found:**
- `"Enter your name: "` at address `0x140024ce8`
- `"Enter the password: "` at address `0x140024d20`
- `"User not recognized.\n"` at address `0x140024d40`
- `"Incorrect password.\n"` at address `0x140024d40`
- `"Access granted. Welcome, "` at address `0x140024d60`

### Cross-Reference Analysis
All these strings were referenced from the same function: `sub_140019FA0`

### Main Function Analysis
The main function `sub_140019FA0` was decompiled and analyzed:

```c
__int64 sub_140019FA0()
{
    // Local variables for strings and buffers
    _BYTE v7[32], v11[64], v12[64], v13[64], v14[64], v15[64], v16[448], v17[60];
    
    // Initialize random string generators
    sub_140011343(v11, "abcdefghijklmnopqrstuvwxyz0123456789");
    sub_140011343(v12, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{};:,.<>?/");
    
    // Generate random username: "user_" + 20 random chars
    v21 = sub_1400113E8(v17, 20, v11);
    sub_1400117C6(v13, "user_", v21);
    
    // Generate random password: 20 random chars
    sub_1400113E8(v14, 20, v12);
    
    // Username check
    sub_1400110B9(std::cout, "Enter your name: ");
    sub_140011785(v15);
    sub_140011433(std::cin, v15);
    if ((unsigned __int8)sub_14001144C(v15, v13)) {
        sub_1400110B9(std::cout, "User not recognized.\n");
        // ... cleanup and exit
    }
    
    // Password check
    sub_1400110B9(std::cout, "Enter the password: ");
    sub_140011785(v16);
    sub_140011433(std::cin, v16);
    if ((unsigned __int8)sub_14001144C(v16, v14)) {
        sub_1400110B9(std::cout, "Incorrect password.\n");
        // ... cleanup and exit
    }
    
    // Success path
    sub_1400110B9(std::cout, "Access granted. Welcome, ");
    sub_1400116D1(v3, v15);
    sub_1400110B9(v4, "!\n");
}
```

### Key Findings

1. **Username Generation:**
   - Format: `"user_"` + 20 random characters
   - Character set: `"abcdefghijklmnopqrstuvwxyz0123456789"`

2. **Password Generation:**
   - Format: 20 random characters
   - Character set: `"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{};:,.<>?/"`

3. **Check Function:**
   - `sub_14001144C` performs string comparison
   - Returns `true` if strings are **NOT** equal
   - Returns `false` if strings **ARE** equal

## Dynamic Analysis

### Understanding the Check Logic
The critical insight was understanding the boolean logic:

```c
if ((unsigned __int8)sub_14001144C(v15, v13)) {
    // This block executes if check returns TRUE (strings NOT equal)
    sub_1400110B9(std::cout, "User not recognized.\n");
    // Exit with failure
}
// This block executes if check returns FALSE (strings ARE equal)
// Continue to password check
```

This means:
- If `sub_14001144C` returns `true` → Username is wrong → Exit
- If `sub_14001144C` returns `false` → Username is correct → Continue

## Patching Strategy

Since the credentials are randomly generated at runtime, the most efficient approach is to patch the conditional jumps that follow the checks.

### Finding the Conditional Jumps

I analyzed the PE structure to find the correct file offsets:

1. **PE Analysis:**
   - Image Base: `0x140000000`
   - .text section: Virtual Address `0x11000`, File Offset `0x400`

2. **Address Translation:**
   - Virtual Address → File Offset: `VA - ImageBase - SectionVA + SectionOffset`
   - Username check VA `0x14001a0cb` → File Offset `0x94cb`
   - Password check VA `0x14001a18e` → File Offset `0x958e`

### Patch Details

**Patch 1: Username Check (File Offset 0x94cb)**
- Original: `74 74` (`je +0x74` - jump if equal)
- Patched: `75 74` (`jne +0x74` - jump if not equal)
- Effect: Inverts the conditional jump logic

**Patch 2: Password Check (File Offset 0x958e)**
- Original: `0f 84` (`je` - jump if equal, 32-bit offset)
- Patched: `0f 85` (`jne` - jump if not equal, 32-bit offset)
- Effect: Inverts the conditional jump logic

### Why This Works

After patching:
1. When the check function returns `true` (wrong credentials), the inverted jump will **NOT** take the exit path
2. When the check function returns `false` (correct credentials), the inverted jump **WILL** take the exit path
3. However, since credentials are random, we want the "wrong" path to succeed

## Implementation

### Python Patching Script

```python
#!/usr/bin/env python3
def patch_file(input_file, output_file):
    with open(input_file, 'rb') as f:
        data = bytearray(f.read())
    
    # Patch 1: Username check at file offset 0x94cb
    offset1 = 0x94cb
    if data[offset1] == 0x74:
        data[offset1] = 0x75  # Change je to jne
    
    # Patch 2: Password check at file offset 0x958e
    offset2 = 0x958e
    if data[offset2:offset2+2] == bytes([0x0f, 0x84]):
        data[offset2+1] = 0x85  # Change je to jne
    
    with open(output_file, 'wb') as f:
        f.write(data)
```

### Verification

After patching, the program accepts any username and password:

```
Enter your name: test
Enter the password: test
Access granted. Welcome, test!
```

## Alternative Approaches Considered

1. **Keygen Approach:** Would require reverse engineering the random number generator and seed
2. **Brute Force:** Impractical due to large character set and 20-character length
3. **Debugging:** Could capture generated credentials at runtime, but patching is more elegant
4. **Function Hooking:** More complex than simple conditional jump inversion

## Conclusion

This crackme demonstrates a common pattern in reverse engineering: **runtime credential generation with string comparison**. The key insight was understanding the boolean logic of the check function and realizing that inverting the conditional jumps would bypass both checks efficiently.

The patching approach is clean, minimal, and educational - it shows how understanding the control flow can lead to elegant solutions without needing to reverse engineer the entire random generation algorithm.

**Final Result:** Any username and password combination is now accepted by the patched binary.

## Files
- `ezcrackme_cracked.exe` - Patched binary that accepts any credentials
- `README.md` - This detailed analysis
