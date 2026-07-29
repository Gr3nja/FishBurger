import sys
import os
import struct
import random
import base64
from PIL import Image
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

PBKDF2_ITERATIONS = 390_000  # パスワードから鍵を導出する際の反復回数(総当たり耐性を上げる)
SALT_SIZE = 16               # ソルトのバイト数


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def get_shuffled_positions(width, height, password):
    positions = [(x, y, c) for y in range(height) for x in range(width) for c in range(3)]
    rng = random.Random(password)
    rng.shuffle(positions)
    return positions


def bytes_to_bits(data: bytes) -> str:
    return "".join(format(b, "08b") for b in data)


def bits_to_bytes(bits: str) -> bytes:
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def encode(input_path, output_path, message, password):
    if not output_path.lower().endswith(".png"):
        raise ValueError("出力ファイルはPNG形式にしてください(非可逆圧縮だと情報が壊れます)。")

    # メッセージを暗号化する(毎回ランダムなソルトを使うので同じ内容でも結果は毎回変わる)
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    token = Fernet(key).encrypt(message.encode("utf-8"))
    payload = salt + token

    # 先頭4バイトにpayloadの長さを入れておく(復号時にどこまで読むか分かるようにするため)
    header = struct.pack(">I", len(payload))
    data = header + payload
    bits = bytes_to_bits(data)

    img = Image.open(input_path).convert("RGB")
    pixels = img.load()
    width, height = img.size

    if len(bits) > width * height * 3:
        raise ValueError("メッセージが長すぎて画像に埋め込めません。より大きい画像を使うか、メッセージを短くしてください。")

    positions = get_shuffled_positions(width, height, password)

    for bit_index, bit in enumerate(bits):
        x, y, c = positions[bit_index]
        pixel = list(pixels[x, y])
        pixel[c] = (pixel[c] & ~1) | int(bit)
        pixels[x, y] = tuple(pixel)

    img.save(output_path)
    print(f"暗号化してメッセージを埋め込みました: {output_path}")


def decode(input_path, password):
    img = Image.open(input_path).convert("RGB")
    pixels = img.load()
    width, height = img.size

    positions = get_shuffled_positions(width, height, password)

    def read_bits(count, start):
        result = []
        for i in range(start, start + count):
            x, y, c = positions[i]
            result.append(str(pixels[x, y][c] & 1))
        return "".join(result)

    # まず先頭32ビット(4バイト)からpayloadの長さを読む
    header_bits = read_bits(32, start=0)
    payload_len = struct.unpack(">I", bits_to_bytes(header_bits))[0]

    # 続けてpayload本体を読む
    payload_bits = read_bits(payload_len * 8, start=32)
    payload = bits_to_bytes(payload_bits)

    salt = payload[:SALT_SIZE]
    token = payload[SALT_SIZE:]

    try:
        key = derive_key(password, salt)
        message = Fernet(key).decrypt(token).decode("utf-8")
        print("復号されたメッセージ:")
        print(message)
    except (InvalidToken, ValueError, struct.error):
        print("復号に失敗しました。パスワードが間違っているか、対象の画像にメッセージが埋め込まれていません。")


def main():
    if len(sys.argv) < 3:
        print("使い方:")
        print("  埋め込み: python main.py encode 入力画像.png 出力画像.png メッセージ パスワード")
        print("  抽出:     python main.py decode 画像.png パスワード")
        return

    mode = sys.argv[1]

    if mode == "encode":
        if len(sys.argv) < 6:
            print("エラー: encodeには 入力画像・出力画像・メッセージ・パスワード が必要です。")
            return
        try:
            encode(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
        except ValueError as e:
            print(f"エラー: {e}")

    elif mode == "decode":
        if len(sys.argv) < 4:
            print("エラー: decodeには 画像・パスワード が必要です。")
            return
        decode(sys.argv[2], sys.argv[3])

    else:
        print("エラー: modeは encode か decode を指定してください。")


if __name__ == "__main__":
    main()