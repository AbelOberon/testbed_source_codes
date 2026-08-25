from socket import *
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad   

# Server Configuration
PORT = 12000

def rsa_encrypt(plaintext, public_key):
    cipher_rsa = PKCS1_OAEP.new(RSA.importKey(public_key))
    return cipher_rsa.encrypt(plaintext)

def aes_encrypt(plaintext, key):
    cipher_aes = AES.new(key, AES.MODE_CBC)
    iv = cipher_aes.iv
    padded = pad(plaintext.encode(), AES.block_size)
    ciphertext = cipher_aes.encrypt(padded)
    return iv + ciphertext

def aes_decrypt(ciphertext, key):
    iv = ciphertext[:16]
    ciphertext = ciphertext[16:]
    cipher_aes = AES.new(key, AES.MODE_CBC, iv)
    decrypted = unpad(cipher_aes.decrypt(ciphertext), AES.block_size)
    return decrypted.decode()

def main():
    server_socket = socket(AF_INET, SOCK_STREAM)
    server_socket.bind(('', PORT))
    server_socket.listen(1)
    print("Server listening on port", PORT)

    while True:
        client_socket, addr = server_socket.accept()
        print("Connection from", addr)

        try:

            client_public_key = client_socket.recv(4096) 
            print("Received client public key") 
            session_key = get_random_bytes(16)

            encrypted_session_key = rsa_encrypt(session_key, client_public_key)
            client_socket.send(encrypted_session_key)
            print("Session key sent to client")

            # Handle client communication
            while True:
                try:
                    data = client_socket.recv(2048)
                    if not data:
                        break


                    decrypted_message = aes_decrypt(data, session_key)
                    try:
                        light_value = int(decrypted_message.strip())
                        print(f"Received light value: {light_value}")


                        if light_value <= 180:
                            response = "ON"
                        else:
                            response = "OFF"

                        encrypted_response = aes_encrypt(response, session_key)
                        client_socket.send(encrypted_response)
                        print(f"Sent response: {response}")

                    except ValueError:
                        print("Invalid light value format")
                        break

                except Exception as e:
                    print(f"Error in client loop: {str(e)}")
                    break

        except Exception as e:
            print(f"Error handling client: {str(e)}")
        finally:
            client_socket.close()
            print("Disconnected from client")

if __name__ == "__main__":
    main()