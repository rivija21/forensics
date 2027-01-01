import unicodedata

text = open("paste.txt", encoding="utf-8").read()
print(text)
for i, ch in enumerate(text):
    if ord(ch) > 127:
        print(i, f"U+{ord(ch):04X}", unicodedata.name(ch, "UNKNOWN"))