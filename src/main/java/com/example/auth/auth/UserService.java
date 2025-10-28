package com.example.auth.auth;

import com.example.auth.auth.model.User;
import com.example.auth.security.PasswordUtils;

public class UserService {
    private final UserRepository repository;

    public UserService(UserRepository repository) {
        this.repository = repository;
    }

    public void register(String username, String rawPassword, String role) {
        String salt = PasswordUtils.generateSalt();
        String hash = PasswordUtils.hashPassword(rawPassword, salt);
        repository.save(new User(username, hash, salt, role));
    }

    public boolean authenticate(String username, String rawPassword) {
        User user = repository.findByUsername(username);
        if (user == null) return false;
        return PasswordUtils.verifyPassword(rawPassword, user.getPasswordHash(), user.getSalt());
    }

    public String getRole(String username) {
        User user = repository.findByUsername(username);
        return user != null ? user.getRole() : null;
    }
}
