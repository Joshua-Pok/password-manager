package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/gob"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

type KDFParams struct {
	Time    uint32 //iterations
	Memory  uint32 //KiB
	Threads uint8
	KeyLen  uint32
	saltLen uint32
}

type cliCommand struct {
	name        string
	description string
	callback    func(cfg *Config, args []string) error
}

type Config struct {
	currentUser StoredUser
}

type VaultEntry struct {
	Username string
	Password string
	Notes    string
}

type Vault struct {
	Entries map[string]VaultEntry
}

type User struct { //User object that will store user info
	Username      string
	Password      []byte
	Salt          []byte
	LoginVerifier []byte
	Vault         []byte
}

type StoredUser struct {
	Username      string
	Salt          []byte
	LoginVerifier []byte
	Vault         []byte
	Params        KDFParams
}

var commands = map[string]cliCommand{
	"login": {
		name:        "login",
		description: "Login to password manager",
		callback:    commandLogin,
	},
	"addpassword": {
		name:        "addpassword",
		description: "add a password to user's vault",
		callback:    commandAddPassword,
	},
	"getPassword": {
		name: "getPassword",
		description: "retrieve password from the vault",
		callback: commandgetPassword
	}
}


func (cfg *Config)IsLoggedIn() bool{
	return cfg.currentUser.Username != ""
}


func commandLogin(cfg *Config, args []string) error{


	if len(args) < 1{
		return fmt.Errorf("Usage: login <username>")
	}
	username := args[0]


	stored, err := deserializeUser(username)
	if err != nil{
		return err
	}


	fmt.Println("Enter your password: ")
	scanner := bufio.NewScanner(os.Stdin)


	if !scanner.Scan(){
		fmt.Errorf("failed to read password")
	}


	password := scanner.Text()


	ok, err := verify






}

func (v Vault) getPassword(site string) (username, password, notes string) {
	entry := v.Entries[site]

	return entry.Username, entry.Password, entry.Notes

}

func (v Vault) addPassword(site, username, password, notes string) (bool, error) {

	v.Entries[site] = VaultEntry{
		Username: username,
		Password: password,
		Notes:    notes,
	}

	return true, nil

}


func verifyPassword(stored StoredUser, password string)(bool, error){
	_, loginKey, err := createEncryptionKey(password, stored.Salt, stored.Params)
	if err != nil{
		return False, err
	}


	sum := sha256.Sum256(loginKey)
	derivedVerifier := sum[:]

	ok := subtle.ConstantTimeCompare(derivedVerifier, stored.LoginVerifier) //keeps amount of time to compare each byte the same so attackers cant learn any info from timing
	if !ok{
		return false, nil
	}


	return true, nil
} 

func serializeVault(v Vault) ([]byte, error) {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(v); err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}

func deserializeVault(b []byte) (Vault, error) {
	var v Vault
	err := gob.NewDecoder(bytes.NewReader(b)).Decode(&v)
	return v, err

}

func deserializeUser(username string) (StoredUser, error) {

	f, err := os.Open(username + ".user")
	if err != nil {
		return StoredUser{}, err
	}

	defer f.Close()

	user := StoredUser{}
	dec := gob.NewDecoder(f)

	err = dec.Decode(&user)
	if err != nil {
		return StoredUser{}, err
	}

	return user, nil

}

func createUser(username, password string) error {
	// choose KDF params

	params := KDFParams{
		Time:    3,
		Memory:  64 * 1024,
		Threads: 1,
		KeyLen:  32,
		saltLen: 16,
	}

	salt := make([]byte, params.saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	//create Encryption key

	encKey, loginKey, err := createEncryptionKey(password, salt, params)
	if err != nil {
		return err
	}

	v := Vault{
		Entries: make(map[string]VaultEntry),
	}
	vaultBytes, err := serializeVault(v)
	if err != nil {
		return err
	}

	encryptedVault, err := encryptUserDocument(encKey, vaultBytes)
	if err != nil {
		return err
	}

	sum := sha256.Sum256(loginKey) //returns fixed size array
	loginVerifier := sum[:]        //copy into a slice because our loginVerifier expects a slice

	//create user

	user := StoredUser{
		Username:      username,
		Salt:          salt,
		LoginVerifier: loginVerifier,
		Vault:         encryptedVault,
		Params:        params,
	}

	filename := username + ".user"
	f, err := os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	//os.Openfile lets us control 3 things: name, flags, permissions,
	// os.O_CREATE etc etc means open this file for writing, if it dosent exist create it, if it exists wipe it
	if err != nil {
		return err
	}

	defer f.Close()

	if err := gob.NewEncoder(f).Encode(&user); err != nil {
		return err
	}
	return nil

}

func createEncryptionKey(password string, salt []byte, p KDFParams) (loginpass []byte, encryptKey []byte, err error) { //we will use a KDF to derieve a secret key from our users password

	masterkey := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, p.KeyLen)

	encKey := make([]byte, 32)
	loginKey := make([]byte, 32)

	// HKDF = HMAC based Key derivation function
	// takes secret master key,additional context info and produces new derieved keys

	h1 := hkdf.New(sha256.New, masterkey, nil, []byte("password-manager:enc-key"))
	if _, err := io.ReadFull(h1, encKey); err != nil {
		log.Fatal(err)
	}
	h2 := hkdf.New(sha256.New, masterkey, nil, []byte("password-manager:login-key"))
	if _, err := io.ReadFull(h2, loginKey); err != nil {
		log.Fatal(err)
	}

	return encKey, loginKey, nil

}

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

func CleanInput(input string) []string {
	lowercase := strings.ToLower(input)
	trimmed_lowercase := strings.TrimSpace(lowercase)
	words := strings.Fields(trimmed_lowercase)

	return words
}

func main() {

	scanner := bufio.NewScanner(os.Stdin)

	config := &Config{}

	for true {
		fmt.Println("PasswordManager >")

		if !scanner.Scan() {
			break
		}

		input := scanner.Text()

		inputArr := CleanInput(input)

		if len(inputArr) == 0 {
			continue
		}

		cmd, ok := commands[inputArr[0]]
		if !ok {
			fmt.Println("unknown command!")
		}

		args := inputArr[1:]
		if err := cmd.callback(config, args); err != nil {
			fmt.Println("Error executing command: ", err)
		}

	}

	if err := scanner.Err(); err != nil {
		fmt.Println("error reading input:", err)
	}
	// fmt.Println("Hello World")
	//
	// key := make([]byte, 32) //make random 32 bit key for now
	//
	// if _, err := io.ReadFull(rand.Reader, key); err != nil {
	// 	log.Fatal(err)
	// }
	//
	// plainText := []byte("testing")
	//
	// encrypted, err := encryptUserDocument(key, plainText)
	// if err != nil {
	// 	log.Fatal(err)
	// }
	//
	// fmt.Printf("Encrypted: %s\n", base64.StdEncoding.EncodeToString(encrypted))
	//
	// decrypted, err := decryptUserDocument(key, encrypted)
	// if err != nil {
	// 	log.Fatal(err)
	// }
	//
	// fmt.Printf("Decrypted: %s\n", string(decrypted))
}
