package com.example.gradle;

import com.example.UserService;

public class CacheHelper {
    public void callService() throws Exception {
        new UserService().executeQuery("gradle");
    }
}
