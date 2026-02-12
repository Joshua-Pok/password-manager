package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"log"
)

func encryptUserDocument(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	} //creates AES block

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	} //wraps AES block cipher into AES GCM mode

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	} //generates random nonce

	cipherText := gcm.Seal(nonce, nonce, plaintext, nil)
	return cipherText, nil

}

func decryptUserDocument(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]

	plainText, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}

	return plainText, nil

}

func main() {
	fmt.Println("Hello World")

	key := make([]byte, 32) //make random 32 bit key for now

	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		log.Fatal(err)
	}

	plainText := []byte("testing")

	encrypted, err := encryptUserDocument(key, plainText)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("Encrypted: %s\n", base64.StdEncoding.EncodeToString(encrypted))

	decrypted, err := decryptUserDocument(key, encrypted)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("Decrypted: %s\n", string(decrypted))
}
