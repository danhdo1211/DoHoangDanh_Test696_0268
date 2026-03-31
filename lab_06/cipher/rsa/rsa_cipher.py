import rsa
import os
 
class RSACipher:
    def __init__(self):
        self.keys_folder = os.path.join(os.path.dirname(__file__), 'keys')
        os.makedirs(self.keys_folder, exist_ok=True)
 
    def generate_keys(self):
        (public_key, private_key) = rsa.newkeys(2048)
        with open(os.path.join(self.keys_folder, 'public_key.pem'), 'wb') as f:
            f.write(public_key.save_pkcs1())
        with open(os.path.join(self.keys_folder, 'private_key.pem'), 'wb') as f:
            f.write(private_key.save_pkcs1())
 
    def load_keys(self):
        with open(os.path.join(self.keys_folder, 'public_key.pem'), 'rb') as f:
            public_key = rsa.PublicKey.load_pkcs1(f.read())
        with open(os.path.join(self.keys_folder, 'private_key.pem'), 'rb') as f:
            private_key = rsa.PrivateKey.load_pkcs1(f.read())
        return private_key, public_key
 
    def encrypt(self, message, key):
        return rsa.encrypt(message.encode(), key)
 
    def decrypt(self, ciphertext, key):
        return rsa.decrypt(ciphertext, key).decode()
 
    def sign(self, message, private_key):
        return rsa.sign(message.encode(), private_key, 'SHA-256')
 
    def verify(self, message, signature, public_key):
        try:
            rsa.verify(message.encode(), signature, public_key)
            return True
        except:
            return False