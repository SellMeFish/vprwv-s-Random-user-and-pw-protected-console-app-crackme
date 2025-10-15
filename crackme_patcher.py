import sys
import os

def patch_crackme(input_file, output_file):
    
    if not os.path.exists(input_file):
        print(f"Error: {input_file} not found!")
        return False
    
    try:
        with open(input_file, 'rb') as f:
            data = bytearray(f.read())
        
        print(f"Patching {input_file}...")
        print(f"Original file size: {len(data)} bytes")
        
        patches_applied = 0
        
        # Patch 1: Username check at file offset 0x94cb
        # Original: 74 74 (je +0x74 - jump if equal)
        # Patched:  75 74 (jne +0x74 - jump if not equal)
        offset1 = 0x94cb
        print(f"\nPatch 1: Username check at offset 0x{offset1:x}")
        print(f"  Original bytes: {data[offset1:offset1+2].hex()}")
        
        if data[offset1] == 0x74:
            data[offset1] = 0x75  # Change je to jne
            print(f"  Patched bytes:  {data[offset1:offset1+2].hex()}")
            print(f"  [OK] Username check bypassed!")
            patches_applied += 1
        else:
            print(f"  [WARNING] Expected byte 0x74, found 0x{data[offset1]:02x}")
        
        # Patch 2: Password check at file offset 0x958e
        # Original: 0f 84 (je - jump if equal, 32-bit offset)
        # Patched:  0f 85 (jne - jump if not equal, 32-bit offset)
        offset2 = 0x958e
        print(f"\nPatch 2: Password check at offset 0x{offset2:x}")
        print(f"  Original bytes: {data[offset2:offset2+6].hex()}")
        
        if data[offset2:offset2+2] == bytes([0x0f, 0x84]):
            data[offset2+1] = 0x85  # Change je to jne
            print(f"  Patched bytes:  {data[offset2:offset2+6].hex()}")
            print(f"  [OK] Password check bypassed!")
            patches_applied += 1
        else:
            print(f"  [WARNING] Expected bytes 0f 84, found {data[offset2:offset2+2].hex()}")
        
        with open(output_file, 'wb') as f:
            f.write(data)
        
        print(f"\n[OK] Patched file saved to: {output_file}")
        print(f"  File size: {len(data)} bytes")
        print(f"  Patches applied: {patches_applied}/2")
        
        return patches_applied == 2
        
    except Exception as e:
        print(f"Error during patching: {e}")
        return False

def explain_patching():
    print("=" * 70)
    print("CRACKME PATCHING EXPLANATION")
    print("=" * 70)
    print()
    print("The crackme generates random username and password at runtime.")
    print("It then validates user input against these generated credentials.")
    print()
    print("ORIGINAL LOGIC:")
    print("  if (user_input != generated_username) {")
    print("      print('User not recognized');")
    print("      exit();")
    print("  }")
    print("  if (user_input != generated_password) {")
    print("      print('Incorrect password');")
    print("      exit();")
    print("  }")
    print("  print('Access granted');")
    print()
    print("PATCHING STRATEGY:")
    print("  We invert the conditional jumps (je -> jne) so that:")
    print("  - Wrong credentials lead to success path")
    print("  - Correct credentials would lead to failure (but we don't care)")
    print()
    print("PATCHED LOGIC (conceptually):")
    print("  if (user_input != generated_username) {")
    print("      // Skip this block due to inverted jump")
    print("  }")
    print("  if (user_input != generated_password) {")
    print("      // Skip this block due to inverted jump")
    print("  }")
    print("  print('Access granted'); // Always executed")
    print()
    print("TECHNICAL DETAILS:")
    print("  - Username check: 74 74 -> 75 74 (je +0x74 -> jne +0x74)")
    print("  - Password check: 0f 84 -> 0f 85 (je -> jne)")
    print("  - File offsets calculated from PE structure analysis")
    print("=" * 70)

if __name__ == "__main__":
    print("Crackme Patcher for vprwv's Random User and Password Protected Console App")
    print()
    
    if len(sys.argv) == 3:
        input_file = sys.argv[1]
        output_file = sys.argv[2]
        
        success = patch_crackme(input_file, output_file)
        
        if success:
            print("\n" + "=" * 70)
            print("CRACKME SUCCESSFULLY PATCHED!")
            print("=" * 70)
            print(f"Run '{output_file}' and enter any username/password.")
            print("The program will now accept any credentials.")
            print("=" * 70)
        else:
            print("\n[ERROR] Patching failed!")
            sys.exit(1)
    
    elif len(sys.argv) == 2 and sys.argv[1] == "--explain":
        explain_patching()
    
    else:
        print("Usage:")
        print(f"  {sys.argv[0]} <input_file> <output_file>  - Patch the crackme")
        print(f"  {sys.argv[0]} --explain                   - Explain the patching technique")
        print()
        print("Example:")
        print(f"  {sys.argv[0]} ezcrackme.exe ezcrackme_cracked.exe")
        sys.exit(1)
